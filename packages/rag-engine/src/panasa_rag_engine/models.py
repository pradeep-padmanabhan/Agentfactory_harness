"""RAG engine models. Every id is opaque and tenant-scoped; no storage path or URI is ever
part of a model that leaves the engine."""

from dataclasses import dataclass, field
from enum import StrEnum
from typing import Final

KB_ID_PREFIX: Final = "kb-"
DOCUMENT_ID_PREFIX: Final = "doc-"
ALL_AGENTS: Final = "*"


class KnowledgeBaseStatus(StrEnum):
    READY = "READY"
    REINDEX_REQUIRED = "REINDEX_REQUIRED"
    """The embedding model or chunking configuration changed: retrieval is refused until
    every document is reindexed."""
    DELETED = "DELETED"


class DocumentStatus(StrEnum):
    SCANNING = "SCANNING"
    REJECTED = "REJECTED"
    ACTIVE = "ACTIVE"
    DELETED = "DELETED"


@dataclass(frozen=True, slots=True)
class EmbeddingIdentity:
    """Recorded with the index: a different model, version or dimension needs a reindex."""

    model_id: str
    version: str
    dimension: int
    semantic: bool
    """``False`` for deterministic test embeddings: never used to claim semantic quality."""

    def compatible(self, other: "EmbeddingIdentity") -> bool:
        return (self.model_id, self.version, self.dimension) == (
            other.model_id,
            other.version,
            other.dimension,
        )


@dataclass(frozen=True, slots=True)
class RerankerIdentity:
    model_id: str
    version: str
    semantic: bool
    metered: bool = False
    """A reranker that calls a metered model must be invoked through the Model Gateway so
    its usage is charged to the run tree (G-O1)."""


@dataclass(frozen=True, slots=True)
class ChunkingConfig:
    chunk_chars: int = 800
    overlap_chars: int = 120

    def __post_init__(self) -> None:
        if not 100 <= self.chunk_chars <= 8_000:
            raise ValueError("chunk_chars must be 100..8000")
        if not 0 <= self.overlap_chars < self.chunk_chars // 2:
            raise ValueError("overlap_chars must be below half the chunk size")


@dataclass(frozen=True, slots=True)
class KnowledgeBase:
    tenant_id: str
    kb_id: str
    name: str
    status: KnowledgeBaseStatus
    embedding: EmbeddingIdentity
    chunking: ChunkingConfig
    allowed_agents: frozenset[str]
    """Agents that may retrieve from this KB; ``{"*"}`` = every agent of the tenant."""
    config_version: int = 1

    def allows_agent(self, agent_id: str) -> bool:
        return ALL_AGENTS in self.allowed_agents or agent_id in self.allowed_agents


@dataclass(frozen=True, slots=True)
class DocumentAccess:
    """Empty principals AND scopes = every authenticated principal of the tenant."""

    principals: frozenset[str] = frozenset()
    scopes: frozenset[str] = frozenset()

    @property
    def open(self) -> bool:
        return not self.principals and not self.scopes


@dataclass(frozen=True, slots=True)
class Document:
    tenant_id: str
    kb_id: str
    document_id: str
    version: int
    title: str
    media_type: str
    status: DocumentStatus
    sha256: str
    size_bytes: int
    chunk_count: int
    access: DocumentAccess
    error_code: str | None = None


@dataclass(frozen=True, slots=True)
class ChunkText:
    ordinal: int
    text: str
    start: int
    end: int
    section: str | None = None


@dataclass(frozen=True, slots=True)
class Requester:
    """Who is retrieving, from the VERIFIED security context only."""

    tenant_id: str
    agent_id: str
    principal_id: str
    subject_id: str | None
    scopes: frozenset[str]

    def identities(self) -> tuple[str, ...]:
        return tuple(i for i in (self.principal_id, self.subject_id) if i)


@dataclass(slots=True)
class Candidate:
    """A candidate chunk that ALREADY passed tenant, KB, status and document-ACL filtering
    inside the store query."""

    chunk_ref: str
    kb_id: str
    document_id: str
    document_title: str
    ordinal: int
    section: str | None = None
    content: str = ""
    lexical_rank: int | None = None
    vector_rank: int | None = None
    vector_score: float | None = None
    fused_score: float = 0.0
    rerank_score: float | None = None
    scores: dict[str, float] = field(default_factory=dict)


def chunk_ref(kb_id: str, document_id: str, version: int, ordinal: int) -> str:
    return f"{kb_id}:{document_id}:v{version}:{ordinal}"
