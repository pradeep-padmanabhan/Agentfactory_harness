"""A minimal in-process ASGI client (standard library only; no httpx/certifi)."""

import json
from typing import Any


async def call(
    app: Any,
    method: str,
    path: str,
    *,
    body: Any = None,
    raw: bytes | None = None,
    token: str | None = None,
    headers: dict[str, str] | None = None,
) -> tuple[int, Any]:
    payload = raw if raw is not None else (b"" if body is None else json.dumps(body).encode())
    header_list = [(b"content-type", b"application/json")]
    header_list.append((b"content-length", str(len(payload)).encode()))
    if token is not None:
        header_list.append((b"authorization", f"Bearer {token}".encode()))
    for name, value in (headers or {}).items():
        header_list.append((name.lower().encode(), value.encode()))
    path, _, query = path.partition("?")
    scope = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": method,
        "scheme": "http",
        "path": path,
        "raw_path": path.encode(),
        "query_string": query.encode(),
        "headers": header_list,
        "client": ("127.0.0.1", 50000),
        "server": ("127.0.0.1", 8000),
    }
    sent = False

    async def receive() -> dict[str, Any]:
        nonlocal sent
        if sent:
            return {"type": "http.disconnect"}
        sent = True
        return {"type": "http.request", "body": payload, "more_body": False}

    status = 0
    chunks: list[bytes] = []

    async def send(message: dict[str, Any]) -> None:
        nonlocal status
        if message["type"] == "http.response.start":
            status = message["status"]
        elif message["type"] == "http.response.body":
            chunks.append(message.get("body", b""))

    await app(scope, receive, send)
    data = b"".join(chunks)
    if not data:
        return status, None
    try:
        return status, json.loads(data)
    except ValueError:
        return status, data.decode("utf-8", errors="replace")
