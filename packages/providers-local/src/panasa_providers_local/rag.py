"""RAG composition for the local runtime (Step 6, D16).

``PANASA_KB_BACKEND`` selects the knowledge index:

* ``sqlite`` (default): the tenant's SQLite index (``PANASA_KB_STORE_FILE``, written by the
  local Factory). Unit tests and historical evidence only; never production-equivalent.
* ``postgres``: the production database (``panasa-providers-postgres``, extra
  ``postgres``) as the RUNTIME role, with ``PANASA_DB_*`` settings. The schema version is
  verified on first connect.

The embedding and reranker are still the RAG engine's DETERMINISTIC TEST adapters
(``semantic=False``): reviewed semantic models are Gate D16-D. Nothing here is a semantic
quality claim.
"""

from collections.abc import Mapping
from pathlib import Path
from typing import Final

from panasa_rag_engine.adapters import HashingTestEmbedding, LexicalTestReranker
from panasa_rag_engine.index import KnowledgeIndex
from panasa_rag_engine.retrieval import RetrievalService
from panasa_rag_engine.sqlite_index import SqliteKnowledgeIndex

ENV_KB_STORE: Final = "PANASA_KB_STORE_FILE"
ENV_KB_BACKEND: Final = "PANASA_KB_BACKEND"
BACKENDS: Final = ("sqlite", "postgres")


class KnowledgeBackendError(ValueError):
    """Configuration codes only (never connection details)."""


def _service(index: "KnowledgeIndex | SqliteKnowledgeIndex") -> RetrievalService:
    return RetrievalService(
        index,
        HashingTestEmbedding(allow_test_use=True),
        LexicalTestReranker(allow_test_use=True),
    )


def local_retrieval_service(store: Path) -> RetrievalService:
    return _service(SqliteKnowledgeIndex(store))


def retrieval_service_from_env(env: Mapping[str, str]) -> RetrievalService | None:
    backend = env.get(ENV_KB_BACKEND, "sqlite")
    if backend not in BACKENDS:
        raise KnowledgeBackendError("unsupported_kb_backend")
    if backend == "postgres":
        try:
            from panasa_providers_postgres import DatabaseSettings, PgKnowledgeIndex
        except ImportError as missing:
            raise KnowledgeBackendError("postgres_backend_not_installed") from missing
        index = PgKnowledgeIndex(
            DatabaseSettings.from_env(env),
            application_name=f"panasa-runtime-{env.get('AGENT_ID', 'unknown')}"[:63],
            check_schema=True,
        )
        return _service(index)
    return local_retrieval_service(Path(env[ENV_KB_STORE])) if env.get(ENV_KB_STORE) else None


__all__ = [
    "ENV_KB_BACKEND",
    "ENV_KB_STORE",
    "KnowledgeBackendError",
    "local_retrieval_service",
    "retrieval_service_from_env",
]
