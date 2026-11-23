"""Structural guarantees: the Factory never imports execution code, refuses production,
and treats another tenant's specialist exactly like an unknown one."""

import ast
from pathlib import Path

import pytest

from panasa_factory_api.app import build_services
from panasa_factory_api.local_auth import LocalAuthRefusedError
from tests.conftest import Factory, execute, factory_env, wizard_body

SOURCE = Path(__file__).resolve().parents[1] / "src" / "panasa_factory_api"
FORBIDDEN = (
    "agent_harness",
    "panasa_providers_local",
    "panasa_providers_aws",
    "panasa_model_gateway",
    "panasa_langgraph_adapter",
    "panasa_runtime_api",
    "langgraph",
    "litellm",
    "boto3",
    "botocore",
    "httpx",
    "requests",
    "jwt",
)

# AR-1118-15 (D16F-C7/C4): the single approved exception, one module in one file. The Factory
# still never imports boto3/botocore directly or any other providers-aws module.
# AR-1123-1 (D16F-R3-R1): the second approved exception, the artifact publisher, which may
# import the AWS artifact store module and nothing else from that package.
ALLOWED_EXCEPTIONS = frozenset(
    {
        ("aws_identity.py", "panasa_providers_aws.cognito_sign_out"),
        ("artifact_publisher.py", "panasa_providers_aws.artifact_store"),
    }
)


def test_factory_imports_no_execution_provider_or_cloud_code() -> None:
    for path in SOURCE.glob("*.py"):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            names: list[str] = []
            if isinstance(node, ast.Import):
                names = [a.name for a in node.names]
            elif isinstance(node, ast.ImportFrom) and node.module:
                names = [node.module]
            for name in names:
                if (path.name, name) in ALLOWED_EXCEPTIONS:
                    continue
                assert name.split(".")[0] not in FORBIDDEN, (path.name, name)


@pytest.mark.parametrize(
    "override",
    [
        {"RUNTIME_ENVIRONMENT": "production"},
        {"PANASA_DEPLOYMENT_TARGET": "customer_aws"},
    ],
)
def test_the_factory_refuses_to_start_outside_local_development(
    tmp_path: Path, override: dict[str, str]
) -> None:
    with pytest.raises(LocalAuthRefusedError):
        build_services({**factory_env(tmp_path), **override})


async def test_another_tenants_specialist_is_refused_like_an_unknown_one(factory: Factory) -> None:
    status, created = await factory.call("dev_b", "POST", "/api/v1/agents", wizard_body("B spec"))
    assert status == 201
    foreign = created["agent_id"]
    await execute(  # even if it were live
        factory, "tenant-b", "UPDATE agents SET live_version = 1 WHERE agent_id = ?", (foreign,)
    )
    results = []
    for specialist in (foreign, "spec-does-not-exist-000000"):
        body = wizard_body("Coordinator", tool_instances=[])
        body["agent_type"] = "orchestrator"
        body["configuration"]["orchestration"] = {"sub_agents": [{"agent_id": specialist}]}
        status, refused = await factory.call("dev", "POST", "/api/v1/agents", body)
        results.append((status, [(e["code"], e["message"]) for e in refused["detail"]]))
    assert results[0] == results[1]
    assert results[0][1] == [("unknown_specialist", "unknown specialist")]


async def test_cors_allows_only_the_local_ui_origin(factory: Factory) -> None:
    from tests.asgi import call

    preflight = {
        "Origin": "http://localhost:5173",
        "Access-Control-Request-Method": "POST",
        "Access-Control-Request-Headers": "authorization,content-type",
    }
    status, _ = await call(factory.app, "OPTIONS", "/api/v1/agents", headers=preflight)
    assert status == 200
    evil = {**preflight, "Origin": "http://evil.example"}
    status, _ = await call(factory.app, "OPTIONS", "/api/v1/agents", headers=evil)
    assert status == 400


@pytest.mark.parametrize("origins", ["*", "https://ui.example.com", "http://localhost:5173,*"])
def test_cors_origins_must_be_local(tmp_path: Path, origins: str) -> None:
    with pytest.raises(ValueError):
        build_services({**factory_env(tmp_path), "PANASA_FACTORY_CORS_ORIGINS": origins})
