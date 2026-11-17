"""H6-NP guard: H-6 stays the DEFAULT and the orchestrator test switch can never reach a
production or ordinary deployment.

1. In-process, through the same Harness entry points the runtime image uses:
   ``start_harness`` refuses a pinned orchestrator; ``start_orchestrator_test_runtime``
   refuses without the switch, refuses PRODUCTION even with the switch, and refuses an
   UNPINNED orchestrator; the deployable composition root (``compose_runtime``) refuses an
   orchestrator without the switch.
2. Statically, by file CONTENT (so files added later are covered): no deployment
   configuration in the repository sets ``PANASA_ORCHESTRATOR_TEST_ACTIVATION``. The only
   permitted occurrences are the ``ecs_service`` Terraform module's refusing validation and
   its ``local.window_env``, gated by ``var.orchestrator_test_window`` (default null,
   refused for production environment names). A literal ``orchestrator_test_window = {``
   value may appear only in the named H6-NP non-production template folder (and in a
   module's own ``tests/*.tftest.hcl``, which are never applied to an environment).
"""

import asyncio
import re
from collections.abc import Iterator
from pathlib import Path
from typing import Any, Final

import pytest
from agent_harness.errors import HarnessStartupError
from agent_harness.runtime import (
    ORCHESTRATOR_TEST_ACTIVATION_VALUE,
    ORCHESTRATOR_TEST_ACTIVATION_VARIABLE,
    HarnessDependencies,
    start_harness,
    start_orchestrator_test_runtime,
)
from panasa_providers_local.factory import build_local_providers
from panasa_providers_local.runner import example_definition, runner_environment
from panasa_runtime_core.config import AgentDefinition, FileDefinitionSource
from panasa_runtime_core.testing.builders import orchestration

from panasa_runtime_api.composition import compose_runtime
from tests.cluster import ORCHESTRATOR, TENANT, Cluster, specialist_definition

SWITCH: Final = ORCHESTRATOR_TEST_ACTIVATION_VARIABLE
REPO: Final = Path(__file__).resolve().parents[2]
H6NP_TEMPLATE_DIR: Final = REPO / "docs" / "architecture" / "evidence" / "d16e" / "h6np"
ECS_SERVICE: Final = REPO / "deploy" / "aws" / "modules" / "ecs_service"


def test_the_switch_name_and_value_are_the_ones_the_runbook_names() -> None:
    assert SWITCH == "PANASA_ORCHESTRATOR_TEST_ACTIVATION"
    assert ORCHESTRATOR_TEST_ACTIVATION_VALUE == "enabled-incomplete"


# --- 1. runtime refusals --------------------------------------------------------------


@pytest.fixture
def window(tmp_path: Path) -> Iterator[Cluster]:
    """The H6-NP window's definitions on disk (no processes are started)."""
    c = Cluster(tmp_path)
    c.deploy_orchestra(
        [specialist_definition("orders-local"), specialist_definition("payer-local")]
    )
    yield c


def _deps(env: dict[str, str]) -> HarnessDependencies:
    providers = build_local_providers(runner_environment(env))
    return HarnessDependencies(
        definition_source=FileDefinitionSource(providers.settings.definitions_dir),
        activation_source=None,
        verifier=None,
        key_store=providers.keys,
        audit=providers.audit,
    )


def _env(c: Cluster, **extra: str) -> dict[str, str]:
    return c.env(ORCHESTRATOR, **extra)


@pytest.mark.parametrize("environment", ["development", "test"])
def test_start_harness_refuses_the_pinned_orchestrator_even_with_the_switch(
    window: Cluster, environment: str
) -> None:
    env = _env(window, RUNTIME_ENVIRONMENT=environment)  # the switch IS set here
    assert env[SWITCH] == ORCHESTRATOR_TEST_ACTIVATION_VALUE
    with pytest.raises(HarnessStartupError, match="orchestration_not_available"):
        asyncio.run(start_harness(env, _deps(env)))
    refused = [
        e for e in window.audit(ORCHESTRATOR) if e["event_type"] == "agent.activation_refused"
    ]
    assert refused  # the refusal is audited
    assert not [
        e for e in window.audit(ORCHESTRATOR) if e["event_type"] == "agent.activation_recorded"
    ]


def test_the_test_runtime_refuses_without_the_switch(window: Cluster) -> None:
    env = _env(window, **{SWITCH: ""})
    with pytest.raises(HarnessStartupError, match="orchestrator_test_activation_not_enabled"):
        asyncio.run(start_orchestrator_test_runtime(env, _deps(env)))


@pytest.mark.parametrize(
    "value", ["enabled", "true", "1", "ENABLED-INCOMPLETE", " enabled-incomplete"]
)
def test_only_the_exact_switch_value_activates(window: Cluster, value: str) -> None:
    env = _env(window, **{SWITCH: value})
    with pytest.raises(HarnessStartupError, match="orchestrator_test_activation_not_enabled"):
        asyncio.run(start_orchestrator_test_runtime(env, _deps(env)))


def test_the_test_runtime_refuses_production_even_with_the_switch(window: Cluster) -> None:
    deps = _deps(_env(window))  # local providers are themselves refused in production
    env = _env(window, RUNTIME_ENVIRONMENT="production")
    assert env[SWITCH] == ORCHESTRATOR_TEST_ACTIVATION_VALUE
    with pytest.raises(HarnessStartupError, match="forbidden_in_production"):
        asyncio.run(start_orchestrator_test_runtime(env, deps))
    assert not [
        e for e in window.audit(ORCHESTRATOR) if e["event_type"] == "agent.activation_recorded"
    ]


def test_the_test_runtime_refuses_an_unpinned_orchestrator(tmp_path: Path) -> None:
    c = Cluster(tmp_path)
    data: dict[str, Any] = example_definition(TENANT, ORCHESTRATOR).model_dump(mode="json")
    data["role"] = "orchestrator"
    data["capabilities"] = {
        "guardrails": data["capabilities"]["guardrails"],
        "orchestration": orchestration("orders-local", "payer-local"),  # legacy, NOT pinned
    }
    c.deploy_standard(AgentDefinition.model_validate(data))
    env = c.env(ORCHESTRATOR, **{SWITCH: ORCHESTRATOR_TEST_ACTIVATION_VALUE})
    with pytest.raises(HarnessStartupError) as refused:
        asyncio.run(start_orchestrator_test_runtime(env, _deps(env)))
    assert set(refused.value.reasons) & {
        "delegation_issuer_requires_pinned_orchestrator",
        "activation:specialist_not_pinned",
    }, refused.value.reasons
    assert not [e for e in c.audit(ORCHESTRATOR) if e["event_type"] == "agent.activation_recorded"]


def test_the_composition_root_refuses_an_orchestrator_without_the_switch(window: Cluster) -> None:
    env = _env(window, **{SWITCH: ""})
    with pytest.raises(HarnessStartupError, match="orchestrator_test_activation_not_enabled"):
        asyncio.run(compose_runtime(env))


def test_the_window_definition_is_a_pinned_orchestrator(window: Cluster) -> None:
    """Sanity: the guard above exercises a definition the test runtime WOULD accept."""
    definition = window.artifacts[ORCHESTRATOR].definition
    assert definition.role == "orchestrator"
    assert definition.capabilities.orchestration is not None
    assert definition.capabilities.orchestration.is_pinned


# --- 2. static: no deployment configuration sets the switch -----------------------------

_SKIP_DIRS: Final = frozenset(
    {
        ".git",
        ".venv",
        "node_modules",
        "__pycache__",
        ".mypy_cache",
        ".ruff_cache",
        ".pytest_cache",
        ".terraform",
        "secrets",  # local secret material: never read
        "dist",
        "build",
    }
)
_PROSE: Final = frozenset({".md", ".txt", ".rst"})  # descriptions, not configuration
_CONFIG_NAME: Final = re.compile(
    r"""(
        \.tf$ | \.tfvars$ | \.tfvars\.json$ | \.hcl$
      | (^|[._-])env($|[._-]) | ^\.env
      | ^(docker-)?compose[^/]*\.ya?ml$
      | ^dockerfile | \.dockerfile$ | ^containerfile
      | task[-_]?def[^/]*\.json$ | container[-_]?def[^/]*\.json$
      | ^buildspec[^/]*\.ya?ml$ | \.service$ | \.ini$ | \.conf$
    )""",
    re.IGNORECASE | re.VERBOSE,
)
_WINDOW_LITERAL: Final = re.compile(r"orchestrator_test_window\s*[=:]\s*\{", re.IGNORECASE)


def _deployment_files() -> Iterator[Path]:
    """Every file under ``deploy/`` and every deployment-shaped file anywhere else."""
    for path in REPO.rglob("*"):
        if not path.is_file() or any(part in _SKIP_DIRS for part in path.parts):
            continue
        if path.suffix.lower() in _PROSE:
            continue
        relative = path.relative_to(REPO)
        under_deploy = relative.parts[0] == "deploy"
        workflow = relative.parts[:2] == (".github", "workflows")
        if under_deploy or workflow or _CONFIG_NAME.search(path.name):
            yield path


def _text(path: Path) -> str | None:
    try:
        if path.stat().st_size > 2_000_000:
            return None
        return path.read_text(encoding="utf-8")
    except (UnicodeDecodeError, OSError):
        return None


def _gated_ecs_service_main(text: str) -> bool:
    """The switch appears exactly once, inside ``local.window_env``, which is empty unless
    ``var.orchestrator_test_window`` is set."""
    match = re.search(
        r"window_env\s*=\s*var\.orchestrator_test_window\s*==\s*null\s*\?\s*\{\s*\}\s*:\s*\{"
        r"(?P<body>[^{}]*)\}",
        text,
    )
    return match is not None and text.count(SWITCH) == 1 and SWITCH in match.group("body")


def _refusing_ecs_service_variables(text: str) -> bool:
    """Every occurrence is a comment, the refusing ``!contains(keys(...))`` condition or
    its error message; and the window variable defaults to null and refuses production."""
    for line in text.splitlines():
        if SWITCH not in line:
            continue
        stripped = line.strip()
        if stripped.startswith(("#", "//")):
            continue
        if "!contains(keys(var.environment_variables)" in stripped:
            continue
        if stripped.startswith("error_message") and "may not be set" in stripped:
            continue
        return False
    window = re.search(r'variable\s+"orchestrator_test_window"\s*\{(?P<body>.*?)\n\}', text, re.S)
    return (
        window is not None
        and re.search(r"default\s*=\s*null", window.group("body")) is not None
        and '"production"' in window.group("body")
    )


def _terraform_module_test(path: Path) -> bool:
    """``terraform test`` files of a module (``modules/<m>/tests/*.tftest.hcl``) exercise
    the module's refusals and the gated window. They are never applied to an environment,
    so they are not deployment configuration."""
    return (
        path.name.endswith(".tftest.hcl")
        and path.parent.name == "tests"
        and "modules" in path.relative_to(REPO).parts
    )


def _permitted(path: Path, text: str) -> bool:
    if path == ECS_SERVICE / "main.tf":
        return _gated_ecs_service_main(text)
    if path == ECS_SERVICE / "variables.tf":
        return _refusing_ecs_service_variables(text)
    return False


def test_no_deployment_configuration_sets_the_orchestrator_test_switch() -> None:
    findings: list[str] = []
    scanned = 0
    for path in _deployment_files():
        text = _text(path)
        if text is None:
            continue
        scanned += 1
        relative = path.relative_to(REPO).as_posix()
        in_template = H6NP_TEMPLATE_DIR in path.parents or _terraform_module_test(path)
        if SWITCH in text and not in_template and not _permitted(path, text):
            findings.append(f"{relative}: sets or mentions {SWITCH}")
        if _WINDOW_LITERAL.search(text) and not in_template:
            findings.append(f"{relative}: sets orchestrator_test_window (H6-NP template only)")
    assert scanned > 0
    assert not findings, findings


def test_the_h6np_template_uses_only_the_gated_window_and_is_non_production() -> None:
    templates = [p for p in H6NP_TEMPLATE_DIR.glob("*.tfvars*") if p.is_file()]
    assert templates, "the named H6-NP non-production template is missing"
    for template in templates:
        text = template.read_text(encoding="utf-8")
        assert SWITCH not in text, f"{template.name}: set the window, never the raw switch"
        assert _WINDOW_LITERAL.search(text), template.name
        environment = re.search(r'^\s*environment\s*=\s*"([^"]+)"', text, re.M)
        assert environment is not None, template.name
        assert environment.group(1).lower() not in {"prod", "production", "live"}


def test_the_static_check_detects_a_violation(tmp_path: Path) -> None:
    """The checker is not vacuous: a tfvars/env/compose/task definition setting the switch,
    and an ungated module, are findings."""
    samples = {
        "x.tfvars": f'environment_variables = {{ {SWITCH} = "enabled-incomplete" }}',
        "runtime.env": f"{SWITCH}=enabled-incomplete",
        "compose.yaml": f"services:\n  rt:\n    environment:\n      {SWITCH}: enabled-incomplete",
        "task-definition.json": f'{{"environment": [{{"name": "{SWITCH}"}}]}}',
    }
    for name, content in samples.items():
        path = tmp_path / name
        path.write_text(content, encoding="utf-8")
        assert _CONFIG_NAME.search(name), name
        assert SWITCH in content and not _permitted(path, content)
    ungated = f'locals {{\n  window_env = {{\n    {SWITCH} = "enabled-incomplete"\n  }}\n}}'
    assert not _gated_ecs_service_main(ungated)
    widened = f'variable "x" {{\n  default = {{ {SWITCH} = "enabled-incomplete" }}\n}}'
    assert not _refusing_ecs_service_variables(widened)
    assert _WINDOW_LITERAL.search('orchestrator_test_window = { approval_ref = "E-5-x" }')
