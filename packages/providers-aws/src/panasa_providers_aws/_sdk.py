"""The ONLY module of the Panasa code base that imports the AWS SDK.

Imports are lazy: importing ``panasa_providers_aws`` does not load ``boto3``. Clients run
with the ECS task role (no static keys in production; see ``settings``). SDK calls are
blocking and are executed off the event loop with ``asyncio.to_thread``.

Clients use short timeouts and a small retry budget: a status read that cannot complete
quickly must fail closed rather than stall a run.
"""

import asyncio
from collections.abc import Callable
from typing import Any, Final

from panasa_providers_aws.settings import AwsProviderSettings

CONNECT_TIMEOUT_SECONDS: Final = 2
READ_TIMEOUT_SECONDS: Final = 2
MAX_ATTEMPTS: Final = 2

THROTTLING_CODES: Final = frozenset(
    {
        "ThrottlingException",
        "Throttling",
        "ProvisionedThroughputExceededException",
        "RequestLimitExceeded",
        "TooManyRequestsException",
    }
)


def client(service: str, settings: AwsProviderSettings) -> Any:
    """A boto3 client for ``service`` in the configured region. The endpoint override is
    honoured only outside production (validated in ``settings``)."""
    import boto3  # the single AWS SDK import
    from botocore.config import Config

    session = boto3.session.Session(region_name=settings.region)
    return session.client(
        service,
        endpoint_url=settings.endpoint_url,
        config=Config(
            connect_timeout=CONNECT_TIMEOUT_SECONDS,
            read_timeout=READ_TIMEOUT_SECONDS,
            retries={"max_attempts": MAX_ATTEMPTS, "mode": "standard"},
        ),
    )


def error_code(exc: BaseException) -> str | None:
    """The AWS error code of an SDK ``ClientError`` (``None`` for transport errors)."""
    response = getattr(exc, "response", None)
    if isinstance(response, dict):
        code = response.get("Error", {}).get("Code")
        return code if isinstance(code, str) else None
    return None


def cancellation_codes(exc: BaseException) -> list[str]:
    """Per-item reasons of a cancelled DynamoDB transaction."""
    response = getattr(exc, "response", None)
    if not isinstance(response, dict):
        return []
    return [str(r.get("Code", "")) for r in response.get("CancellationReasons", []) or []]


async def call[T](fn: Callable[..., T], /, *args: Any, **kwargs: Any) -> T:
    """Run a blocking SDK call without blocking the event loop."""
    return await asyncio.to_thread(fn, *args, **kwargs)
