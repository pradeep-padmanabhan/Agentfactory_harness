"""Panasa PostgreSQL providers (D16).

``PgKnowledgeIndex`` is exported LAZILY: importing this package (as the Decision Authority
does) never loads the knowledge index or the RAG engine. Only code that asks for it does.
"""

from typing import TYPE_CHECKING, Any

from panasa_providers_postgres.connection import TenantScope, create_pool, scoped, tenant_scope
from panasa_providers_postgres.migrations import (
    MigrationChecksumError,
    MigrationError,
    SchemaVersionError,
    migrate,
    verify_schema,
)
from panasa_providers_postgres.settings import DatabaseSettings, DatabaseSettingsError

if TYPE_CHECKING:
    from panasa_providers_postgres.knowledge_index import PgKnowledgeIndex


def __getattr__(name: str) -> Any:
    if name == "PgKnowledgeIndex":
        from panasa_providers_postgres.knowledge_index import PgKnowledgeIndex

        return PgKnowledgeIndex
    raise AttributeError(name)


__all__ = [
    "DatabaseSettings",
    "DatabaseSettingsError",
    "MigrationChecksumError",
    "MigrationError",
    "PgKnowledgeIndex",
    "SchemaVersionError",
    "TenantScope",
    "create_pool",
    "migrate",
    "scoped",
    "tenant_scope",
    "verify_schema",
]
