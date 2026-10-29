"""Loopback HTTP client to local runtimes (standard library; no certifi/httpx). Only
``http://127.0.0.1:<port>`` URLs from the supervisor's own records are ever called."""

import asyncio
import json
import urllib.error
import urllib.request
from typing import Any, Final
from urllib.parse import urlsplit

MAX_REPLY_BYTES: Final = 512 * 1024


class RuntimeUnavailableError(Exception):
    pass


def _call(
    url: str,
    method: str,
    path: str,
    token: str | None,
    body: Any,
    extra_headers: dict[str, str] | None = None,
) -> tuple[int, Any]:
    parts = urlsplit(url)
    if parts.scheme != "http" or parts.hostname != "127.0.0.1":
        raise RuntimeUnavailableError("non_loopback_runtime_url")
    data = None if body is None else json.dumps(body).encode("utf-8")
    headers = {"Content-Type": "application/json"}
    if token is not None:
        headers["Authorization"] = f"Bearer {token}"
    for name, value in (extra_headers or {}).items():
        headers[name] = value
    request = urllib.request.Request(url + path, data=data, method=method, headers=headers)  # noqa: S310
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(request, timeout=180) as response:
            raw = response.read(MAX_REPLY_BYTES + 1)
            status = int(response.status)
    except urllib.error.HTTPError as error:
        raw = error.read(MAX_REPLY_BYTES + 1)
        status = int(error.code)
    except (urllib.error.URLError, OSError):
        raise RuntimeUnavailableError("runtime_unreachable") from None
    if len(raw) > MAX_REPLY_BYTES:
        raise RuntimeUnavailableError("runtime_reply_too_large")
    try:
        return status, (json.loads(raw) if raw else None)
    except ValueError:
        raise RuntimeUnavailableError("runtime_reply_malformed") from None


async def call(
    url: str,
    method: str,
    path: str,
    *,
    token: str | None = None,
    body: Any = None,
    headers: dict[str, str] | None = None,
) -> tuple[int, Any]:
    return await asyncio.to_thread(_call, url, method, path, token, body, headers)
