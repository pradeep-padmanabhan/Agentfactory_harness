"""Phase 3 security: no secrets in definitions, content-free reports, no registry tables,
no SecurityContext construction, import boundary for the config package."""

import ast
import json
import subprocess
import sys
from pathlib import Path

import pytest

import panasa_runtime_core.config as config_pkg
from panasa_runtime_core.config import ProjectionError
from panasa_runtime_core.testing.builders import NOW
from tests.legacy_parity.fake_catalog import FIXTURE_NAMES, project, with_changes
from tests.security.test_import_boundary import FORBIDDEN

CONFIG_SOURCES = sorted(Path(config_pkg.__file__).parent.glob("*.py"))
REGISTRY_TABLES = (
    "panasa-agents",
    "panasa-agent-versions",
    "panasa-knowledge-bases",
    "panasa-guardrail-policies",
)


def _code_without_docstrings(source: Path) -> str:
    """Executable code only: comments are dropped by ast, docstrings removed explicitly."""
    tree = ast.parse(source.read_text(encoding="utf-8"))
    for node in ast.walk(tree):
        if isinstance(node, ast.Module | ast.ClassDef | ast.FunctionDef | ast.AsyncFunctionDef):
            body = node.body
            if body and isinstance(body[0], ast.Expr) and isinstance(body[0].value, ast.Constant):
                body.pop(0)
        if isinstance(node, ast.ClassDef | ast.Module):
            # attribute docstrings: bare string expressions after assignments
            node.body = [
                stmt
                for stmt in node.body
                if not (isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Constant))
            ]
    return ast.unparse(tree)


@pytest.mark.parametrize("source", CONFIG_SOURCES, ids=lambda p: p.name)
def test_config_never_references_factory_registry_tables(source: Path) -> None:
    code = _code_without_docstrings(source)
    for table in REGISTRY_TABLES:
        assert table not in code, f"{source.name} references {table}"
    assert "boto" not in code


@pytest.mark.parametrize("source", CONFIG_SOURCES, ids=lambda p: p.name)
def test_config_never_issues_security_contexts(source: Path) -> None:
    text = source.read_text(encoding="utf-8")
    assert "SecurityContext.issue" not in text and "SecurityContext(" not in text


@pytest.mark.parametrize("fixture", FIXTURE_NAMES)
def test_projection_report_is_content_free(fixture: str) -> None:
    result = project(fixture)
    report = result.report.model_dump_json()
    assert result.definition.prompt.system_prompt not in report
    assert "arn:aws" not in report and "https://" not in report


@pytest.mark.parametrize("fixture", FIXTURE_NAMES)
def test_artifact_contains_references_not_secret_values(fixture: str) -> None:
    text = project(fixture).to_artifact(created_at=NOW).model_dump_json()
    for forbidden in ('"password"', '"secret"', '"token"', '"api_key"', "PRIVATE KEY"):
        assert forbidden not in text


def test_projection_errors_never_echo_values() -> None:
    value = "sk-live-SHOULD-NOT-APPEAR"
    cfg = with_changes("wizard_kb_tools", guardrail_policy_id=value)
    with pytest.raises(ProjectionError) as info:
        project("wizard_kb_tools", cfg)
    assert value not in str(info.value)
    assert all(value not in field for _, field in info.value.problems)


def test_config_package_import_boundary() -> None:
    probe = """
import importlib, json, pkgutil, sys
import panasa_runtime_core.config as c
for m in pkgutil.walk_packages(c.__path__, "panasa_runtime_core.config."):
    importlib.import_module(m.name)
print(json.dumps(sorted(m for m in sys.modules if m.split(".")[0] in %r)))
"""
    result = subprocess.run(
        [sys.executable, "-c", probe % (FORBIDDEN,)],
        capture_output=True,
        text=True,
        check=True,
        timeout=120,
    )
    assert json.loads(result.stdout.strip().splitlines()[-1]) == []
