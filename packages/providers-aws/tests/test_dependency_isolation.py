"""AWS SDK isolation: only ``panasa_providers_aws._sdk`` imports the SDK; Runtime Core and the
Agent Harness neither import nor declare it; importing this package does not load it."""

import ast
import json
import subprocess
import sys
from importlib.metadata import requires
from pathlib import Path

import agent_harness
import panasa_runtime_core

import panasa_providers_aws

SDK_MODULES = {"boto3", "botocore", "aioboto3", "aiobotocore", "s3transfer", "moto"}
OWN = Path(panasa_providers_aws.__file__).parent


def _imported_roots(source_dir: Path) -> dict[str, set[str]]:
    found: dict[str, set[str]] = {}
    for path in source_dir.rglob("*.py"):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        roots: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                roots |= {alias.name.split(".")[0] for alias in node.names}
            elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
                roots.add(node.module.split(".")[0])
        found[path.name if path.parent == source_dir else str(path.relative_to(source_dir))] = roots
    return found


def test_only_the_sdk_module_imports_the_aws_sdk() -> None:
    offenders = {name for name, roots in _imported_roots(OWN).items() if roots & SDK_MODULES} - {
        "_sdk.py"
    }
    assert offenders == set()
    assert _imported_roots(OWN)["_sdk.py"] & SDK_MODULES == {"boto3", "botocore"}


def test_core_and_harness_sources_never_import_the_aws_sdk() -> None:
    for package in (panasa_runtime_core, agent_harness):
        roots = _imported_roots(Path(package.__file__).parent)
        offenders = {
            name for name, used in roots.items() if used & (SDK_MODULES | {"panasa_providers_aws"})
        }
        assert offenders == set(), package.__name__


def test_core_and_harness_do_not_declare_the_aws_sdk() -> None:
    for distribution in ("panasa-agent-runtime-core", "panasa-agent-harness"):
        declared = " ".join(requires(distribution) or []).lower()
        assert not any(name in declared for name in SDK_MODULES), distribution


def test_importing_the_provider_package_does_not_load_the_sdk() -> None:
    probe = """
import importlib, json, pkgutil, sys
import panasa_providers_aws
for mod in pkgutil.walk_packages(panasa_providers_aws.__path__, "panasa_providers_aws."):
    importlib.import_module(mod.name)
print(json.dumps(sorted(m for m in sys.modules if m.split(".")[0] in %r)))
"""
    result = subprocess.run(
        [sys.executable, "-c", probe % (sorted(SDK_MODULES),)],
        capture_output=True,
        text=True,
        check=True,
        timeout=120,
    )
    assert json.loads(result.stdout.strip().splitlines()[-1]) == []


def test_the_slim_install_modules_load_without_the_harness() -> None:
    """D16F-C7 (AR-1118-15): the separate start-up step and the sign-out adapter run in the
    Factory and Decision Authority images, where the Harness, model gateway and Runtime Core
    extras are NOT installed. Blocking those imports must not stop these modules loading."""
    import subprocess
    import sys

    probe = (
        "import sys\n"
        "for name in ('agent_harness', 'panasa_model_gateway', 'panasa_runtime_core'):\n"
        "    sys.modules[name] = None\n"
        "import panasa_providers_aws._sdk, panasa_providers_aws.secret_files\n"
        "import panasa_providers_aws.cognito_sign_out, panasa_providers_aws.launch\n"
        "assert 'boto3' not in sys.modules\n"
        "print('ok')\n"
    )
    result = subprocess.run(
        [sys.executable, "-I", "-c", probe], capture_output=True, text=True, timeout=60
    )
    assert result.stdout.strip() == "ok", result.stderr
