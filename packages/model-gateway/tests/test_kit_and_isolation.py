import ast
import sys
from pathlib import Path

from panasa_model_gateway.ledger import SpendLedger
from panasa_model_gateway.mock import MockAdapter
from panasa_model_gateway.service import ModelGatewayService
from panasa_model_gateway.testing.kit import GatewayUnderTest, gateway_contract_problems
from tests.helpers import catalog

SRC = Path(__file__).resolve().parents[1] / "src" / "panasa_model_gateway"
FORBIDDEN = {
    "boto3",
    "botocore",
    "aiobotocore",
    "httpx",
    "requests",
    "urllib3",
    "aiohttp",
    "socket",
    "litellm",
    "openai",
    "anthropic",
    "langgraph",
    "langchain",
    "panasa_providers_aws",
}


async def test_the_mock_gateway_passes_the_contract_kit(tmp_path: Path) -> None:
    counter = {"n": 0}

    async def make(allocation: float) -> GatewayUnderTest:
        class Counting(MockAdapter):
            async def invoke(self, call):  # type: ignore[no-untyped-def]
                counter["n"] += 1
                return await super().invoke(call)

        book = SpendLedger(
            tmp_path / f"kit-{allocation}.sqlite",
            allocation_usd=allocation,
            run_cap_usd=min(allocation, 0.5),
        )
        service = ModelGatewayService(catalog(), {"mock": Counting()}, ledger=book)
        return GatewayUnderTest(
            gateway=service, adapter_calls=lambda: counter["n"], model_id="mock-priced"
        )

    assert await gateway_contract_problems(make) == []


def test_the_package_imports_no_sdk_network_or_framework() -> None:
    for file in SRC.rglob("*.py"):
        tree = ast.parse(file.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            names: list[str] = []
            if isinstance(node, ast.Import):
                names = [a.name for a in node.names]
            elif isinstance(node, ast.ImportFrom) and node.module:
                names = [node.module]
            for name in names:
                assert name.split(".")[0] not in FORBIDDEN, (file.name, name)


def test_importing_the_gateway_loads_no_sdk() -> None:
    import panasa_model_gateway.service  # noqa: F401

    assert not {"boto3", "botocore", "panasa_providers_aws"} & set(sys.modules)
