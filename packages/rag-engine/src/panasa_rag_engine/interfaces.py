"""Pluggable RAG engine interfaces. Implementations of semantic models, external rerankers
and malware scanners are adapters installed only after review (Step 6 §7)."""

from collections.abc import Sequence
from dataclasses import dataclass
from enum import StrEnum
from typing import Literal, Protocol, runtime_checkable

from panasa_rag_engine.models import Candidate, EmbeddingIdentity, RerankerIdentity

EmbeddingPurpose = Literal["document", "query"]


@runtime_checkable
class EmbeddingProvider(Protocol):
    @property
    def identity(self) -> EmbeddingIdentity: ...

    async def embed(self, texts: Sequence[str], purpose: EmbeddingPurpose) -> list[list[float]]:
        """One L2-normalised vector of ``identity.dimension`` per text."""
        ...


@runtime_checkable
class Reranker(Protocol):
    @property
    def identity(self) -> RerankerIdentity: ...

    async def rerank(self, query: str, candidates: Sequence[Candidate]) -> list[float]:
        """One score in [0, 1] per candidate, same order."""
        ...


class ScanVerdict(StrEnum):
    CLEAN = "clean"
    INFECTED = "infected"
    ERROR = "error"


@dataclass(frozen=True, slots=True)
class ScanResult:
    verdict: ScanVerdict
    engine: str
    reason_code: str | None = None
    """A code only (never a file name or content), e.g. ``malware_scanner_unavailable``."""


@runtime_checkable
class MalwareScanner(Protocol):
    @property
    def production_ready(self) -> bool: ...

    async def scan(self, data: bytes) -> ScanResult:
        """Fail closed: anything other than ``CLEAN`` refuses the upload."""
        ...


@runtime_checkable
class ContentScreen(Protocol):
    """Ingestion-time content screening (R69 check 3). The runtime's context guardrail is
    the second, independent layer at retrieval time."""

    async def blocked(self, text: str) -> str | None:
        """A reason code if the text must not be indexed, else ``None``."""
        ...


@runtime_checkable
class DocumentStore(Protocol):
    """Private storage for ORIGINAL uploaded documents (D16-3). PostgreSQL keeps metadata,
    chunks, embeddings, indexing state and permissions; the original bytes live here.

    Keys are opaque and never leave the engine. Implementations must be private (no public
    URLs), encrypted at rest in production and scoped by tenant."""

    @property
    def production_ready(self) -> bool: ...

    async def put(self, tenant_id: str, document_id: str, version: int, data: bytes) -> str:
        """Store one version; returns its opaque key."""
        ...

    async def get(self, tenant_id: str, key: str) -> bytes | None: ...

    async def delete(self, tenant_id: str, key: str) -> None:
        """Idempotent."""
        ...
