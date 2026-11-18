"""R5 (D16-C D-B): the Decision Authority cannot initialise or invoke the Agent Harness, a
model, RAG or a tool executor. Checked on the installed dependency closure (none of them is
installed), on the modules
the service actually loads, and by its own start-up refusal."""

import importlib.metadata
import subprocess
import sys
from pathlib import Path

from panasa_decision_authority.__main__ import FORBIDDEN_MODULES, preflight

PACKAGE = Path(__file__).resolve().parents[1]
ABSENT = {
    "panasa-agent-harness",
    "panasa-rag-engine",  # PS-1: an optional extra of providers-postgres, never installed here
    "panasa-model-gateway",
    "panasa-langgraph-adapter",
    "panasa-providers-local",
    "litellm",
    "langgraph",
    "langchain-core",
    "httpx",
    "requests",
}
# AR-1118-15 (D16F-C7): the AWS image installs the SLIM providers-aws (boto3, botocore) for the
# separate container start-up step only, which then execs this service. They may be INSTALLED
# there, but the service never LOADS them: its preflight refuses to start if it did
# (FORBIDDEN_MODULES, checked by test_the_service_loads_none_of_them). Everything above stays
# absent from the installed closure, including the providers-aws runtime extra (the Harness).
INSTALLED_ONLY_FOR_THE_START_UP_STEP = {"panasa-providers-aws", "boto3", "botocore"}


def test_the_start_up_step_packages_are_never_loaded_by_the_service() -> None:
    names = {"panasa_providers_aws", "boto3", "botocore"}
    assert names <= FORBIDDEN_MODULES
    assert {n.replace("_", "-") for n in names} == INSTALLED_ONLY_FOR_THE_START_UP_STEP


def test_no_harness_model_or_tool_package_is_installed() -> None:
    installed = {d.metadata["Name"].lower() for d in importlib.metadata.distributions()}
    assert installed.isdisjoint(ABSENT)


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
