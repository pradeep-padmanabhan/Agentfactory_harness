"""D16F F5 (AR-1123-7): the runtime's AWS boundary. Exactly ONE runtime module,
``aws_delivery.py``, may reference ``panasa_providers_aws`` (by import or by module-name
string for a lazy import), and only two of its modules: ``artifact_store`` (read-only S3
retrieval, F5-D1) and ``factory`` (the customer-signed activation path, F5-D2). No runtime
module touches the AWS SDK itself, and importing the runtime does not load it."""

import ast
import json
import re
import subprocess
import sys
from pathlib import Path

import panasa_runtime_api

SRC = Path(panasa_runtime_api.__file__).parent
SDK = {"boto3", "botocore", "aioboto3", "aiobotocore", "s3transfer"}
ALLOWED = {
    "aws_delivery.py": {"panasa_providers_aws.artifact_store", "panasa_providers_aws.factory"}
}
NAME = re.compile(r"panasa_providers_aws(?:\.[A-Za-z_][A-Za-z0-9_]*)*")


def _sdk_roots(path: Path) -> set[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"))
    roots: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            roots |= {alias.name.split(".")[0] for alias in node.names}
        elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
            roots.add(node.module.split(".")[0])
    return roots & SDK


def test_only_aws_delivery_references_the_aws_provider_package() -> None:
    found: dict[str, set[str]] = {}
    for path in sorted(SRC.rglob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        documentation = set()
        for node in ast.walk(tree):  # module/class/function docstrings are prose, not imports
            body = getattr(node, "body", None)
            if isinstance(body, list) and body and isinstance(body[0], ast.Expr):
                value = body[0].value
                if isinstance(value, ast.Constant) and isinstance(value.value, str):
                    documentation.add(value.value)
        references: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                references |= {
                    a.name for a in node.names if a.name.startswith("panasa_providers_aws")
                }
            elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
                if node.module.startswith("panasa_providers_aws"):
                    references.add(node.module)
            elif (
                isinstance(node, ast.Constant)
                and isinstance(node.value, str)
                and node.value not in documentation
            ):
                references |= set(NAME.findall(node.value))
        if references:
            found[str(path.relative_to(SRC))] = references
    assert found == ALLOWED


def test_no_runtime_module_imports_the_aws_sdk() -> None:
    for path in SRC.rglob("*.py"):
        assert _sdk_roots(path) == set(), path.name


def test_importing_the_runtime_does_not_load_the_aws_sdk() -> None:
    probe = (
        "import json, sys\n"
        "import panasa_runtime_api.tenant_host, panasa_runtime_api.aws_delivery\n"
        "print(json.dumps(sorted(m for m in sys.modules if m.split('.')[0] in "
        f"{sorted(SDK | {'panasa_providers_aws'})!r})))\n"
    )
    out = subprocess.run(
        [sys.executable, "-c", probe], capture_output=True, text=True, check=True
    ).stdout
    assert json.loads(out) == []
