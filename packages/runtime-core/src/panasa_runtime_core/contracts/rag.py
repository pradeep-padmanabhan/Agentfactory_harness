"""RAG retrieval contract with bounded results (00 §11, §14)."""

from typing import Annotated, Protocol, runtime_checkable

from pydantic import Field, StringConstraints

from panasa_runtime_core.contracts.common import CoreModel, Frozen
from panasa_runtime_core.contracts.security import SecurityContext

MAX_TOP_K = 50


class RAGQuery(CoreModel):
    query: Annotated[str, StringConstraints(min_length=1, max_length=10_000)]
    top_k: int = Field(default=5, ge=1, le=MAX_TOP_K)
    filters: Annotated[
        dict[
            Annotated[str, StringConstraints(pattern=r"^[A-Za-z][A-Za-z0-9_.-]{0,63}$")],
            Annotated[str, StringConstraints(max_length=256)],
        ],
        Frozen,
    ] = Field(default_factory=dict, max_length=32)


class RetrievedChunk(CoreModel):
    content: Annotated[str, StringConstraints(max_length=100_000)]
    source_ref: Annotated[str, StringConstraints(min_length=1, max_length=1024)]
    score: float | None = None


class RetrievalResult(CoreModel):
    chunks: tuple[RetrievedChunk, ...] = Field(default=(), max_length=MAX_TOP_K)


@runtime_checkable
class RAGProvider(Protocol):
    async def retrieve(
        self, query: RAGQuery, security_context: SecurityContext
    ) -> RetrievalResult: ...
