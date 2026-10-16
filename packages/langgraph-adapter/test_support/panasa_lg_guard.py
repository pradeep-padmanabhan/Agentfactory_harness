"""pytest plugin used when another package's suite (the Harness security suite) runs on the
LangGraph engine: ``-p panasa_lg_guard`` with this folder on ``PYTHONPATH``.

- A LangSmith endpoint (non-routable) and API key are always set, so any LangSmith client
  the adapter created by accident would try to connect and be refused and recorded.
- ``PANASA_LG_GUARD_TRACING=on`` additionally switches tracing ON through the environment:
  PRODUCTION runs must then be refused by the engine (``ConfigurationError``), and
  non-production runs must still make no outbound attempt.
- Every non-loopback connection is refused and recorded; the session fails if any was
  attempted (even if a test swallowed the error).
"""

import os
import socket
from typing import Any

import pytest

os.environ["PANASA_TEST_ENGINE"] = "langgraph"
if os.environ.get("PANASA_LG_GUARD_TRACING") == "on":
    os.environ["LANGSMITH_TRACING"] = "true"
    os.environ["LANGCHAIN_TRACING_V2"] = "true"
os.environ["LANGSMITH_ENDPOINT"] = "http://203.0.113.1:9"  # TEST-NET-3, non-routable
os.environ["LANGSMITH_API_KEY"] = "-".join(["guard", "dummy", "value"])  # not a credential
os.environ["LANGGRAPH_STRICT_MSGPACK"] = "true"

ATTEMPTS: list[str] = []
_real_connect = socket.socket.connect


def _loopback_only(self: socket.socket, address: Any) -> Any:
    host = address[0] if isinstance(address, tuple) else address
    if host not in ("127.0.0.1", "::1", "localhost"):
        ATTEMPTS.append(str(address))
        raise ConnectionRefusedError("outbound network refused by panasa_lg_guard")
    return _real_connect(self, address)


def _refuse(address: Any, *args: Any, **kwargs: Any) -> None:
    ATTEMPTS.append(str(address))
    raise ConnectionRefusedError("outbound network refused by panasa_lg_guard")


socket.socket.connect = _loopback_only  # type: ignore[method-assign]
socket.create_connection = _refuse  # type: ignore[assignment]


INVOCATIONS: list[str] = []


def _count_invocations() -> None:
    """Prove the suite really ran on LangGraph: count compiled-graph invocations."""
    from panasa_langgraph_adapter import engine

    original = engine.compile_spec

    def counting(spec: Any, node_factory: Any) -> Any:
        INVOCATIONS.append(spec.name)
        return original(spec, node_factory)

    engine.compile_spec = counting


_count_invocations()


def pytest_sessionfinish(session: pytest.Session, exitstatus: int) -> None:
    mode = os.environ.get("PANASA_LG_GUARD_TRACING", "off")
    print(
        f"\npanasa_lg_guard: engine=langgraph tracing={mode} "
        f"graph_invocations={len(INVOCATIONS)} outbound_attempts={len(ATTEMPTS)}"
    )
    if ATTEMPTS or not INVOCATIONS:
        session.exitstatus = pytest.ExitCode.TESTS_FAILED
