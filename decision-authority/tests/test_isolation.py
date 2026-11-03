"""R5 (D16-C D-B): the Decision Authority cannot initialise or invoke the Agent Harness, a
model, RAG or a tool executor. Checked on the installed dependency closure, on the modules
the service actually loads, and by its own start-up refusal."""

import importlib.metadata
import subprocess
import sys
from pathlib import Path

from panasa_decision_authority.__main__ import FORBIDDEN_MODULES, preflight

PACKAGE = Path(__file__).resolve().parents[1]
ABSENT = {
    "panasa-agent-harness",
    "panasa-model-gateway",
    "panasa-langgraph-adapter",
    "panasa-providers-local",
    "panasa-providers-aws",
    "litellm",
    "langgraph",
    "langchain-core",
    "boto3",
    "botocore",
    "httpx",
    "requests",
}


def test_no_harness_model_or_tool_package_is_installed() -> None:
    installed = {d.metadata["Name"].lower() for d in importlib.metadata.distributions()}
    assert installed.isdisjoint(ABSENT)
    # the one exception, installed only because providers-postgres depends on it, is never
    # imported (next test) and has no network or model dependency of its own
    assert "panasa-rag-engine" in installed


def test_the_service_loads_none_of_them() -> None:
    """A fresh interpreter, exactly what ``python -m panasa_decision_authority`` imports."""
    probe = (
        "import sys\n"
        "import panasa_decision_authority.__main__ as m\n"
        "print(','.join(m.loaded_forbidden_modules()))\n"
    )
    result = subprocess.run(
        [sys.executable, "-c", probe], cwd=PACKAGE, capture_output=True, text=True, timeout=60
    )
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == ""


def test_a_loaded_forbidden_module_refuses_start() -> None:
    sys.modules.setdefault("agent_harness", type(sys)("agent_harness"))
    try:
        assert preflight({}) == "forbidden_modules_loaded:agent_harness"
    finally:
        sys.modules.pop("agent_harness", None)
    assert "panasa_rag_engine" in FORBIDDEN_MODULES
