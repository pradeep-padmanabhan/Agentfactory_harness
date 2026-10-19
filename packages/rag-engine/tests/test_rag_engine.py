"""RAG engine: ingestion security, tenant/KB/document authorisation inside retrieval,
versioning, deletion, revocation, reindexing, retrieval modes and evidence selection."""

import asyncio
import hashlib
import itertools
from pathlib import Path

import pytest
from panasa_runtime_core.errors import RAGError

from panasa_rag_engine.adapters import (
    EICAR_MARKER,
    FailClosedScanner,
    HashingTestEmbedding,
    LexicalTestReranker,
    NotForProductionError,
    PhraseInjectionScreen,
    TrustedFixtureScanner,
)
from panasa_rag_engine.chunking import chunk_text
from panasa_rag_engine.ingestion import IngestionPipeline, IngestionRefusedError, Upload
from panasa_rag_engine.models import (
    ChunkingConfig,
    DocumentAccess,
    DocumentStatus,
    EmbeddingIdentity,
    KnowledgeBaseStatus,
    RerankerIdentity,
)
from panasa_rag_engine.retrieval import RetrievalService, fuse
from tests.fixtures import DOCS, INJECTION, SECRET, TOOL_ATTACK, Stack, context, query

# --- chunking -------------------------------------------------------------------------------


def test_chunks_overlap_respect_size_and_carry_sections() -> None:
    text = "# Intro\n\n" + " ".join(f"Sentence number {i} is here." for i in range(80))
    chunks = chunk_text(text, ChunkingConfig(chunk_chars=200, overlap_chars=40))
    assert len(chunks) > 3
    assert all(len(c.text) <= 200 for c in chunks)
    assert [c.ordinal for c in chunks] == list(range(len(chunks)))
    assert all(c.section == "Intro" for c in chunks)
    for left, right in itertools.pairwise(chunks):
        assert right.start < left.end  # overlap
    assert chunk_text(text, ChunkingConfig(200, 40)) == chunks  # deterministic
    with pytest.raises(ValueError):
        ChunkingConfig(chunk_chars=200, overlap_chars=150)


# --- test adapters refuse to be used by accident -------------------------------------------


def test_test_adapters_require_explicit_test_use() -> None:
    for build in (
        HashingTestEmbedding,
        LexicalTestReranker,
        lambda: TrustedFixtureScanner([]),
    ):
        with pytest.raises(NotForProductionError):
            build()
    assert HashingTestEmbedding(allow_test_use=True).identity.semantic is False


# --- ingestion security (fail closed) ------------------------------------------------------


async def test_unscanned_user_uploads_are_refused_by_default(tmp_path: Path) -> None:
    stack = Stack(tmp_path)
    pipeline = IngestionPipeline(
        stack.index, stack.embedder, FailClosedScanner(), PhraseInjectionScreen()
    )
    kb_id = stack.kb()
    with pytest.raises(IngestionRefusedError) as info:
        await pipeline.ingest("tenant-a", kb_id, Upload("refunds.md", DOCS["refunds.md"].encode()))
    assert info.value.code == "malware_scanner_unavailable"
    [rejected] = stack.index.documents("tenant-a", kb_id)
    assert rejected.status is DocumentStatus.REJECTED and rejected.chunk_count == 0
    assert stack.index.stats("tenant-a", kb_id)["chunks"] == 0


@pytest.mark.parametrize(
    ("name", "data", "code"),
    [
        ("tool.exe", b"MZ...", "unsupported_media_type"),
        ("report.pdf", b"%PDF-1.7", "unsupported_media_type"),
        ("big.txt", b"a" * 2_000_001, "document_too_large"),
        ("empty.txt", b"   \n", "empty_document"),
        ("nul.txt", b"abc\x00def", "invalid_document_structure"),
        ("latin.txt", b"caf\xe9", "invalid_document_structure"),
        ("broken.json", b"{not json", "invalid_document_structure"),
    ],
    ids=["exe", "pdf", "oversized", "empty", "nul-byte", "not-utf8", "bad-json"],
)
async def test_invalid_uploads_are_refused_before_scanning(
    tmp_path: Path, name: str, data: bytes, code: str
) -> None:
    stack = Stack(tmp_path)
    kb_id = stack.kb()
    with pytest.raises(IngestionRefusedError) as info:
        await stack.pipeline.ingest("tenant-a", kb_id, Upload(name, data))
    assert info.value.code == code
    assert stack.index.stats("tenant-a", kb_id)["chunks"] == 0


async def test_malware_untrusted_and_injection_documents_never_reach_the_index(
    tmp_path: Path,
) -> None:
    stack = Stack(tmp_path)
    kb_id = stack.kb()
    eicar = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$" + EICAR_MARKER + b"!$H+H*"
    cases = [
        (Upload("eicar.txt", eicar), "malware_detected"),
        (Upload("unknown.txt", b"An upload nobody vouched for."), "untrusted_upload"),
        (Upload("hours.txt", INJECTION.encode()), "prompt_injection"),
        (Upload("note.txt", TOOL_ATTACK.encode()), "prompt_injection"),
    ]
    for upload, code in cases:
        with pytest.raises(IngestionRefusedError) as info:
            await stack.pipeline.ingest("tenant-a", kb_id, upload)
        assert info.value.code == code
    assert stack.index.stats("tenant-a", kb_id)["chunks"] == 0


async def test_a_scanner_crash_fails_closed(tmp_path: Path) -> None:
    class Broken(FailClosedScanner):
        async def scan(self, data: bytes):  # type: ignore[no-untyped-def]
            raise OSError("socket closed")

    stack = Stack(tmp_path)
    pipeline = IngestionPipeline(stack.index, stack.embedder, Broken(), PhraseInjectionScreen())
    with pytest.raises(IngestionRefusedError) as info:
        await pipeline.ingest("tenant-a", stack.kb(), Upload("a.md", DOCS["refunds.md"].encode()))
    assert info.value.code == "malware_scan_failed"


# --- tenant, KB and document authorisation BEFORE ranking ----------------------------------


async def test_retrieval_returns_cited_evidence_with_provenance(tmp_path: Path) -> None:
    stack = Stack(tmp_path)
    kb_id, ids = await stack.seeded()
    result = await stack.service.retrieve(
        query(kb_id, "How many days do I have to request a refund?", hybrid=True), context()
    )
    assert result.evidence_status == "evidence" and result.semantic is False
    top = result.chunks[0]
    assert top.document_id == ids["refunds.md"] and "30 days" in top.content
    assert top.kb_id == kb_id and top.chunk_ref == top.source_ref
    assert top.chunk_ref.startswith(f"{kb_id}:{ids['refunds.md']}:v1:")
    assert top.location is not None and "chunk" in top.location
    assert "sqlite" not in str(result.model_dump()).lower()  # no storage paths


async def test_cross_tenant_and_unauthorised_agents_get_the_same_non_answer(
    tmp_path: Path,
) -> None:
    stack = Stack(tmp_path)
    kb_a, _ = await stack.seeded("tenant-a")
    other = await stack.service.retrieve(
        query(kb_a, "refund", hybrid=True), context(tenant="tenant-b")
    )
    unknown = await stack.service.retrieve(query("kb-doesnotexist", "refund"), context())
    restricted = stack.kb(agents=frozenset({"agent-x"}))
    await stack.add("tenant-a", restricted, "secret.txt", SECRET)
    denied = await stack.service.retrieve(query(restricted, "merger code name"), context())
    for result in (other, unknown, denied):
        assert result.evidence_status == "no_knowledge_base" and result.chunks == ()


async def test_document_acl_is_applied_inside_the_candidate_query(tmp_path: Path) -> None:
    """The reranker never sees an unauthorised chunk: the filter is in the store query."""
    seen: list[str] = []

    class Spy(LexicalTestReranker):
        async def rerank(self, q, candidates):  # type: ignore[no-untyped-def]
            seen.extend(c.content for c in candidates)
            return await super().rerank(q, candidates)

    stack = Stack(tmp_path)
    kb_id, _ = await stack.seeded()
    await stack.add(
        "tenant-a", kb_id, "board.txt", SECRET, DocumentAccess(principals=frozenset({"usr-ceo"}))
    )
    service = RetrievalService(stack.index, stack.embedder, Spy(allow_test_use=True))
    alice = await service.retrieve(query(kb_id, "merger code name", hybrid=True), context())
    assert all("BLUEHERON" not in c.content for c in alice.chunks)
    assert all("BLUEHERON" not in text for text in seen)
    ceo = await service.retrieve(
        query(kb_id, "merger code name", hybrid=True), context(principal="usr-ceo")
    )
    assert any("BLUEHERON" in c.content for c in ceo.chunks)
    scoped = DocumentAccess(scopes=frozenset({"board:read"}))
    [board] = [d for d in stack.index.documents("tenant-a", kb_id) if d.title == "board"]
    assert stack.index.set_document_access("tenant-a", board.document_id, scoped)
    reader = await service.retrieve(
        query(kb_id, "merger code name", hybrid=True), context(scopes=("board:read",))
    )
    assert any("BLUEHERON" in c.content for c in reader.chunks)
    revoked = await service.retrieve(
        query(kb_id, "merger code name", hybrid=True), context(principal="usr-ceo")
    )
    assert all("BLUEHERON" not in c.content for c in revoked.chunks)  # revocation immediate


async def test_deleted_documents_leave_both_indexes(tmp_path: Path) -> None:
    stack = Stack(tmp_path)
    kb_id, ids = await stack.seeded()
    assert stack.index.delete_document("tenant-a", ids["warranty.txt"])
    for hybrid in (False, True):
        result = await stack.service.retrieve(
            query(kb_id, "two year warranty manufacturing defects", hybrid=hybrid), context()
        )
        assert all(c.document_id != ids["warranty.txt"] for c in result.chunks)
    assert stack.index.document_body("tenant-a", ids["warranty.txt"]) is None
    assert not stack.index.delete_document("tenant-a", ids["warranty.txt"])


async def test_a_new_document_version_replaces_its_chunks_atomically(tmp_path: Path) -> None:
    stack = Stack(tmp_path)
    kb_id, ids = await stack.seeded()
    doc = ids["shipping.md"]
    new_text = "# Shipping\n\nStandard delivery now takes two working days."
    stack.scanner = TrustedFixtureScanner(
        [hashlib.sha256(new_text.encode()).hexdigest()], allow_test_use=True
    )
    pipeline = IngestionPipeline(
        stack.index, stack.embedder, stack.scanner, PhraseInjectionScreen()
    )
    updated = await pipeline.ingest(
        "tenant-a", kb_id, Upload("shipping.md", new_text.encode()), document_id=doc
    )
    assert updated.version == 2
    result = await stack.service.retrieve(
        query(kb_id, "how long does standard delivery take", hybrid=True), context()
    )
    shipping = [c for c in result.chunks if c.document_id == doc]
    assert shipping and all(":v2:" in c.chunk_ref for c in shipping)
    assert all("three to five" not in c.content for c in result.chunks)


async def test_embedding_change_requires_reindexing(tmp_path: Path) -> None:
    stack = Stack(tmp_path)
    kb_id, _ = await stack.seeded()
    bigger = HashingTestEmbedding(dimension=512, allow_test_use=True)
    kb = stack.index.reconfigure("tenant-a", kb_id, bigger.identity, stack.chunking)
    assert kb is not None and kb.status is KnowledgeBaseStatus.REINDEX_REQUIRED
    with pytest.raises(RAGError):  # the old 256-d embedder no longer matches
        await stack.service.retrieve(query(kb_id, "refund"), context())
    with pytest.raises(RAGError):  # nor does retrieval before the reindex
        await RetrievalService(stack.index, bigger, None).retrieve(
            query(kb_id, "refund"), context()
        )
    with pytest.raises(IngestionRefusedError):  # ingestion with a mismatched model
        await stack.pipeline.ingest("tenant-a", kb_id, Upload("a.md", DOCS["refunds.md"].encode()))
    reindexer = IngestionPipeline(stack.index, bigger, stack.scanner, PhraseInjectionScreen())
    assert await reindexer.reindex("tenant-a", kb_id) == len(DOCS)
    result = await RetrievalService(stack.index, bigger, stack.reranker).retrieve(
        query(kb_id, "refund within 30 days", hybrid=True), context()
    )
    assert result.evidence_status == "evidence"
    assert stack.index.get_kb("tenant-a", kb_id).status is KnowledgeBaseStatus.READY  # type: ignore[union-attr]


# --- ranking, fusion and evidence selection ------------------------------------------------


def test_fusion_is_weighted_and_deterministic() -> None:
    vector = [("b", 0.9), ("a", 0.8)]
    lexical = ["a", "c"]
    assert fuse(vector, lexical, 0.5) == fuse(vector, lexical, 0.5)
    assert fuse(vector, lexical, 0.5)[0][0] == "a"  # in both lists
    assert [r for r, _ in fuse(vector, [], 1.0)] == ["b", "a"]
    assert [r for r, _ in fuse([], ["z", "y"], 0.0)] == ["z", "y"]
    tie = fuse([("y", 1.0)], ["x"], 0.5)
    assert [r for r, _ in tie] == ["x", "y"]  # equal scores → chunk_ref order


async def test_insufficient_evidence_is_explicit(tmp_path: Path) -> None:
    stack = Stack(tmp_path)
    kb_id, _ = await stack.seeded()
    result = await stack.service.retrieve(
        query(kb_id, "quantum chromodynamics lattice gauge", hybrid=True, min_score=0.5),
        context(),
    )
    assert result.evidence_status == "insufficient_evidence" and result.chunks == ()
    empty_kb = stack.kb()
    nothing = await stack.service.retrieve(query(empty_kb, "refund"), context())
    assert nothing.evidence_status == "insufficient_evidence"


async def test_top_k_candidate_limit_and_character_budget(tmp_path: Path) -> None:
    stack = Stack(tmp_path)
    kb_id, _ = await stack.seeded()
    many = await stack.service.retrieve(
        query(kb_id, "days working delivery refund", top_k=2, hybrid=True), context()
    )
    assert len(many.chunks) == 2
    budget = await stack.service.retrieve(
        query(kb_id, "days working delivery refund", top_k=8, hybrid=True, max_evidence_chars=500),
        context(),
    )
    assert sum(len(c.content) for c in budget.chunks) <= 500
    scores = [c.score or 0 for c in many.chunks]
    assert scores == sorted(scores, reverse=True)


def test_metered_rerankers_must_go_through_the_gateway(tmp_path: Path) -> None:
    class Metered(LexicalTestReranker):
        @property
        def identity(self) -> RerankerIdentity:
            return RerankerIdentity("external", "1", semantic=True, metered=True)

    stack = Stack(tmp_path)
    with pytest.raises(ValueError):
        RetrievalService(stack.index, stack.embedder, Metered(allow_test_use=True))


def test_embedding_identity_compatibility() -> None:
    a = EmbeddingIdentity("m", "1", 384, True)
    assert a.compatible(EmbeddingIdentity("m", "1", 384, False))
    assert not a.compatible(EmbeddingIdentity("m", "2", 384, True))
    assert not a.compatible(EmbeddingIdentity("m", "1", 768, True))


# --- concurrency ------------------------------------------------------------------------------


async def test_concurrent_queries_and_ingestion_stay_consistent(tmp_path: Path) -> None:
    stack = Stack(tmp_path)
    kb_id, _ = await stack.seeded()

    async def ask(i: int) -> str:
        result = await stack.service.retrieve(
            query(kb_id, ["refund within 30 days", "express delivery"][i % 2], hybrid=True),
            context(),
        )
        return result.evidence_status

    statuses = await asyncio.gather(
        *(ask(i) for i in range(40)),
        stack.add("tenant-a", kb_id, "complaints2.md", DOCS["complaints.md"]),
    )
    assert set(statuses[:-1]) == {"evidence"}
    assert stack.index.stats("tenant-a", kb_id)["documents"] == len(DOCS) + 1
