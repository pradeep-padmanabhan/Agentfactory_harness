"""Runtime Core must not pull in frameworks, model routers or cloud SDKs."""

import json
import subprocess
import sys
from importlib.metadata import requires

FORBIDDEN = [
    "langgraph",
    "langchain",
    "litellm",
    "boto3",
    "botocore",
    "aiobotocore",
    "aioboto3",
    "s3transfer",
    "moto",
    "panasa_providers_aws",
    "fastapi",
    "starlette",
    "redis",
    "opentelemetry",
]

_PROBE = """
import importlib, json, pkgutil, sys
import panasa_runtime_core
for mod in pkgutil.walk_packages(panasa_runtime_core.__path__, "panasa_runtime_core."):
    importlib.import_module(mod.name)
forbidden = %r
loaded = sorted(m for m in sys.modules if m.split(".")[0] in forbidden)
print(json.dumps(loaded))
"""


def test_importing_core_loads_no_forbidden_modules() -> None:
    result = subprocess.run(
        [sys.executable, "-c", _PROBE % (FORBIDDEN,)],
        capture_output=True,
        text=True,
        check=True,
        timeout=120,
    )
    assert json.loads(result.stdout.strip().splitlines()[-1]) == []


def test_pydantic_is_the_only_runtime_dependency() -> None:
    declared = requires("panasa-agent-runtime-core") or []
    runtime = [r for r in declared if "extra ==" not in r]
    assert len(runtime) == 1
    assert runtime[0].replace(" ", "").startswith("pydantic")


def test_registry_and_telemetry_are_probed_and_clean() -> None:
    probe = """
import importlib, json, sys
importlib.import_module("panasa_runtime_core.registry")
importlib.import_module("panasa_runtime_core.telemetry")
forbidden = %r
print(json.dumps(sorted(m for m in sys.modules if m.split(".")[0] in forbidden)))
"""
    result = subprocess.run(
        [sys.executable, "-c", probe % (FORBIDDEN,)],
        capture_output=True,
        text=True,
        check=True,
        timeout=120,
    )
    assert json.loads(result.stdout.strip().splitlines()[-1]) == []
