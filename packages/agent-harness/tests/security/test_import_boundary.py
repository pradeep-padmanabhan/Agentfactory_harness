"""The Harness foundation stays framework-neutral: no LangGraph, model routers, cloud SDKs,
web frameworks or Core test support in runtime code."""

import ast
import json
import subprocess
import sys
from importlib.metadata import requires
from pathlib import Path

import agent_harness

FORBIDDEN = [
    "langgraph",
    "langchain",
    "langsmith",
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
    "pytest",
    "tests",
]
PACKAGE = Path(agent_harness.__file__).parent


def test_importing_the_harness_loads_no_forbidden_modules() -> None:
    probe = """
import importlib, json, pkgutil, sys
import agent_harness
for mod in pkgutil.walk_packages(agent_harness.__path__, "agent_harness."):
    importlib.import_module(mod.name)
forbidden = %r
print(json.dumps(sorted(m for m in sys.modules if m.split(".")[0] in forbidden)))
"""
    result = subprocess.run(
        [sys.executable, "-c", probe % (FORBIDDEN,)],
        capture_output=True,
        text=True,
        check=True,
        timeout=120,
        cwd=PACKAGE.parent,
    )
    assert json.loads(result.stdout.strip().splitlines()[-1]) == []


def test_declared_runtime_dependencies_are_exactly_core_and_cryptography() -> None:
    declared = [r.replace(" ", "") for r in requires("panasa-agent-harness") or []]
    runtime = sorted(r for r in declared if "extra==" not in r)
    assert runtime == ["cryptography==50.0.0", "panasa-agent-runtime-core==0.8.0"]


def test_runtime_code_never_imports_core_test_support() -> None:
    offenders = []
    for path in PACKAGE.rglob("*.py"):
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            modules = (
                [a.name for a in node.names]
                if isinstance(node, ast.Import)
                else [node.module or ""]
                if isinstance(node, ast.ImportFrom)
                else []
            )
            offenders += [
                f"{path.name}:{m}" for m in modules if m.startswith("panasa_runtime_core.testing")
            ]
    assert offenders == []
