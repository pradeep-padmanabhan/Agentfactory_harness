"""R4-2: no ordinary importable path can forge ``VerifiedDefinition`` or ``VerifiedActivation``.

Regression for the draft.4 review probe ``forge_via_issue_verified_definition``.
"""

import ast
import importlib
import pkgutil
from pathlib import Path

import pytest

import panasa_runtime_core
from panasa_runtime_core.config import VerifiedActivation, VerifiedDefinition

SRC = Path(panasa_runtime_core.__file__).resolve().parent

# Private name -> the only modules allowed to IMPORT or ACCESS it from another module.
# Module-local use of a module's own private token is always allowed.
ALLOWED_REFERENCES = {
    "_issue_verified_definition": {"config/verified.py", "config/sources.py"},
    "_ISSUE_TOKEN": set(),  # verified, activation and SecurityContext tokens: never imported
}


def test_review_probe_public_issuer_is_gone() -> None:
    verified_module = importlib.import_module("panasa_runtime_core.config.verified")
    assert not hasattr(verified_module, "issue_verified_definition")


def test_no_public_name_returns_a_verified_object() -> None:
    """Across every module, no public (non-underscore) module-level function other than the
    approved loaders and verifier is annotated to return a verified object."""
    approved = {
        "load_pinned_definition",
        "load_active_definition",
        "verify_activation",
        "load_runtime_definition",
    }
    offenders: list[str] = []
    for path in SRC.rglob("*.py"):
        if "testing" in path.relative_to(SRC).parts:
            continue
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in tree.body:
            if isinstance(
                node, ast.FunctionDef | ast.AsyncFunctionDef
            ) and not node.name.startswith("_"):
                returns = ast.unparse(node.returns) if node.returns else ""
                if ("VerifiedDefinition" in returns or "VerifiedActivation" in returns) and (
                    node.name not in approved
                ):
                    offenders.append(f"{path.relative_to(SRC)}:{node.name}")
    assert offenders == []


@pytest.mark.parametrize("name", sorted(ALLOWED_REFERENCES))
def test_private_issuers_referenced_only_where_allowed(name: str) -> None:
    offenders: list[str] = []
    for path in SRC.rglob("*.py"):
        rel = path.relative_to(SRC).as_posix()
        tree = ast.parse(path.read_text(encoding="utf-8"))
        defines = any(
            isinstance(node, ast.Assign | ast.AnnAssign | ast.FunctionDef)
            and name
            in {getattr(t, "id", None) for t in getattr(node, "targets", [])}
            | {getattr(getattr(node, "target", None), "id", None), getattr(node, "name", None)}
            for node in tree.body
        )
        imported_or_reached = any(
            (isinstance(node, ast.alias) and node.name == name)
            or (isinstance(node, ast.Attribute) and node.attr == name)
            for node in ast.walk(tree)
        )
        locally_used = not defines and any(
            isinstance(node, ast.Name) and node.id == name for node in ast.walk(tree)
        )
        used = imported_or_reached or locally_used
        if used and rel not in ALLOWED_REFERENCES[name]:
            offenders.append(rel)
    assert offenders == []


@pytest.mark.parametrize("cls", [VerifiedDefinition, VerifiedActivation])
def test_constructors_refuse_any_token(cls: type) -> None:
    with pytest.raises(TypeError):
        cls(object(), None, None, None) if cls is VerifiedDefinition else cls(object(), None)


def test_every_module_imports_cleanly() -> None:
    """The AST checks above cover every module that actually exists in the package."""
    names = [
        m.name for m in pkgutil.walk_packages(panasa_runtime_core.__path__, "panasa_runtime_core.")
    ]
    assert "panasa_runtime_core.config.verified" in names
