"""The ONLY module of the Panasa code base that imports the AWS SDK.

Imports are lazy: importing ``panasa_providers_aws`` does not load ``boto3``. Clients run
with the ECS task role (no static keys in production; see ``settings``). SDK calls are
blocking and are executed off the event loop with ``asyncio.to_thread``.
"""

import asyncio
from collections.abc import Callable
from typing import Any

from panasa_providers_aws.settings import AwsProviderSettings


def client(service: str, settings: AwsProviderSettings) -> Any:
    """A boto3 client for ``service`` in the configured region. The endpoint override is
    honoured only outside production (validated in ``settings``)."""
    import boto3  # the single AWS SDK import

    session = boto3.session.Session(region_name=settings.region)
    return session.client(service, endpoint_url=settings.endpoint_url)


async def call[T](fn: Callable[..., T], /, *args: Any, **kwargs: Any) -> T:
    """Run a blocking SDK call without blocking the event loop."""
    return await asyncio.to_thread(fn, *args, **kwargs)
