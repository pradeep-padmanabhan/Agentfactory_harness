"""RAG retrieval contract with bounded results (00 §11, §14).

draft.8 (C8-4): the query names the knowledge base from the VERIFIED definition; the
provider must search only that KB, scoped to the caller's tenant and agent. Results are
bounded in count and in total size."""

from typing import Annotated, Final, Protocol, Self, runtime_checkable

from pydantic import Field, StringConstraints, model_validator

from panasa_runtime_core.contracts.common import CoreModel, Frozen
from panasa_runtime_core.contracts.references import KnowledgeBaseRef
from panasa_runtime_core.contracts.security import SecurityContext

MAX_TOP_K = 50
MAX_RETRIEVAL_CHARS: Final = 200_000
"""draft.8: total characters of all chunks in one result."""


class RAGQuery(CoreModel):
    knowledge_base: KnowledgeBaseRef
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

    @model_validator(mode="after")
    def _bounded_total(self) -> Self:
        if sum(len(c.content) for c in self.chunks) > MAX_RETRIEVAL_CHARS:
            raise ValueError("retrieval result exceeds the total size bound")
        return self


@runtime_checkable
class RAGProvider(Protocol):
    async def retrieve(
        self, query: RAGQuery, security_context: SecurityContext
    ) -> RetrievalResult: ...
