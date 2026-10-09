"""Phase 4.0 evidence (scratch, not adapter code): tracing and outbound-network behaviour of
langgraph 1.2.14 in the isolated evaluation environment.

Usage: python -I p4d2_network_probe.py <scenario>
  control   tracing env ON, no tracing_context        -> shows whether LangSmith tries egress
  guarded   tracing env ON, tracing_context(enabled=False) (the P4-D9 control)
  default   tracing env unset

A socket guard records and refuses every outbound connection attempt (no new dependency).
"""

import asyncio
import json
import os
import socket
import sys
import time

scenario = sys.argv[1]
if scenario in ("control", "guarded"):
    os.environ["LANGSMITH_TRACING"] = "true"
    os.environ["LANGCHAIN_TRACING_V2"] = "true"
    os.environ["LANGSMITH_API_KEY"] = "-".join(["eval", "dummy", "value"])  # not a credential
    os.environ["LANGSMITH_ENDPOINT"] = "http://203.0.113.1:9"  # TEST-NET-3, non-routable
os.environ["LANGGRAPH_STRICT_MSGPACK"] = "true"

attempts: list[str] = []
_real_connect = socket.socket.connect
_real_connect_ex = socket.socket.connect_ex
_real_create_connection = socket.create_connection


loopback: list[str] = []


def _is_loopback(address: object) -> bool:
    host = address[0] if isinstance(address, tuple) else str(address)
    return host in ("127.0.0.1", "::1", "localhost")


def _connect(self: socket.socket, address: object) -> None:
    if _is_loopback(address):  # asyncio self-pipe on Windows
        loopback.append(str(address))
        return _real_connect(self, address)
    attempts.append(f"connect:{address}")
    raise ConnectionRefusedError("outbound connection blocked by evaluation guard")


def _connect_ex(self: socket.socket, address: object) -> int:
    if _is_loopback(address):
        loopback.append(str(address))
        return _real_connect_ex(self, address)
    attempts.append(f"connect_ex:{address}")
    return 111


def _create_connection(address: object, *a: object, **k: object) -> socket.socket:
    if _is_loopback(address):
        loopback.append(str(address))
        return _real_create_connection(address, *a, **k)  # type: ignore[arg-type]
    attempts.append(f"create_connection:{address}")
    raise ConnectionRefusedError("outbound connection blocked by evaluation guard")


socket.socket.connect = _connect  # type: ignore[method-assign]
socket.socket.connect_ex = _connect_ex  # type: ignore[method-assign]
socket.create_connection = _create_connection  # type: ignore[assignment]

from typing import TypedDict  # noqa: E402

from langgraph.graph import END, START, StateGraph  # noqa: E402
from langsmith.run_helpers import tracing_context  # noqa: E402
from langchain_core.tracers.context import _tracing_v2_is_enabled  # noqa: E402


class S(TypedDict):
    n: int


async def step(state: S) -> S:
    return {"n": state["n"] + 1}


builder = StateGraph(S)
builder.add_node("a", step)
builder.add_node("b", step)
builder.add_edge(START, "a")
builder.add_edge("a", "b")
builder.add_edge("b", END)
graph = builder.compile(checkpointer=None, cache=None, store=None)


async def main() -> dict[str, object]:
    if scenario == "guarded":
        with tracing_context(enabled=False):
            tracing_seen = _tracing_v2_is_enabled()
            result = await graph.ainvoke({"n": 0})
    else:
        tracing_seen = _tracing_v2_is_enabled()
        result = await graph.ainvoke({"n": 0})
    return {"result": result, "tracing_enabled_during_run": tracing_seen}


out = asyncio.run(main())
time.sleep(5.0)  # let any background tracing thread try to send (no explicit client use here)
out.update(
    {
        "scenario": scenario,
        "checkpointer_is_none": graph.checkpointer is None,
        "connection_attempts": len(attempts),
        "loopback_connects": len(loopback),
        "attempt_samples": attempts[:3],
    }
)
print(json.dumps(out, default=str))
