"""P4-D7: ``panasa_runtime_core.testing`` is test support only.

Runtime modules never import it, and it depends on pydantic and the standard library only
(no pytest, no test tree, no frameworks or cloud SDKs).
"""

import ast
import json
import subprocess
import sys
from pathlib import Path

import panasa_runtime_core
from tests.security.test_import_boundary import FORBIDDEN

PACKAGE = Path(panasa_runtime_core.__file__).parent
TESTING = PACKAGE / "testing"


def _imported_modules(path: Path) -> set[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"))
    names: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            names.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module is not None:
            names.add(node.module)
            names.update(f"{node.module}.{alias.name}" for alias in node.names)
    return names


def test_runtime_modules_never_import_testing() -> None:
    offenders = [
        str(path.relative_to(PACKAGE))
        for path in PACKAGE.rglob("*.py")
        if TESTING not in path.parents
        and any(m.startswith("panasa_runtime_core.testing") for m in _imported_modules(path))
    ]
    assert offenders == []


def test_testing_has_no_test_framework_or_test_tree_imports() -> None:
    banned = {"pytest", "_pytest", "tests", "hypothesis", *FORBIDDEN}
    offenders = {
        f"{path.name}:{module}"
        for path in TESTING.glob("*.py")
        for module in _imported_modules(path)
        if module.split(".")[0] in banned
    }
    assert offenders == set()


def test_importing_testing_loads_no_pytest() -> None:
    probe = """
import importlib, json, pkgutil, sys
import panasa_runtime_core.testing as t
for mod in pkgutil.walk_packages(t.__path__, "panasa_runtime_core.testing."):
    importlib.import_module(mod.name)
banned = %r
print(json.dumps(sorted(m for m in sys.modules if m.split(".")[0] in banned)))
"""
    banned = ["pytest", "_pytest", "tests", *FORBIDDEN]
    result = subprocess.run(
        [sys.executable, "-c", probe % (banned,)],
        capture_output=True,
        text=True,
        check=True,
        timeout=120,
        cwd=PACKAGE.parent,  # src/: the test tree is not importable from here
    )
    assert json.loads(result.stdout.strip().splitlines()[-1]) == []
