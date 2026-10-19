"""``PANASA_KB_BACKEND`` selection (D16): SQLite by default, PostgreSQL only when explicitly
configured and installed; configuration errors are codes, never connection details."""

import subprocess
import sys
from pathlib import Path

import pytest

from panasa_providers_local.rag import KnowledgeBackendError, retrieval_service_from_env


def test_sqlite_is_the_default_and_needs_a_store(tmp_path: Path) -> None:
    assert retrieval_service_from_env({}) is None
    service = retrieval_service_from_env({"PANASA_KB_STORE_FILE": str(tmp_path / "kb.sqlite")})
    assert service is not None and service.semantic is False


def test_an_unknown_backend_is_refused() -> None:
    with pytest.raises(KnowledgeBackendError, match="unsupported_kb_backend"):
        retrieval_service_from_env({"PANASA_KB_BACKEND": "elasticsearch"})


def test_postgres_without_the_extra_is_refused(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setitem(sys.modules, "panasa_providers_postgres", None)
    with pytest.raises(KnowledgeBackendError, match="postgres_backend_not_installed"):
        retrieval_service_from_env({"PANASA_KB_BACKEND": "postgres"})


def test_the_postgres_backend_is_never_imported_by_default() -> None:
    code = (
        "import sys, panasa_providers_local.factory; "
        "print('panasa_providers_postgres' in sys.modules, 'asyncpg' in sys.modules)"
    )
    result = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True)
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == "False False"
