"""Scratch evidence: LangGraph scheduling semantics the adapter relies on."""
import asyncio, json, operator, os, socket
from typing import Annotated, TypedDict
os.environ["LANGGRAPH_STRICT_MSGPACK"] = "true"
def refuse(*a, **k): raise AssertionError("network")
_rc = socket.socket.connect
def guard(self, addr):
    host = addr[0] if isinstance(addr, tuple) else str(addr)
    if host not in ("127.0.0.1", "::1", "localhost"): raise AssertionError("network")
    return _rc(self, addr)
socket.socket.connect = guard; socket.create_connection = refuse
from langgraph.graph import StateGraph, START, END
from langgraph.types import Send
from langgraph.errors import GraphRecursionError
from langsmith.run_helpers import tracing_context

class S(TypedDict):
    items: list[int]
    done: Annotated[list[int], operator.add]

live = 0; peak = 0; calls = {}
async def worker(state):
    global live, peak
    i = state["i"]; calls[i] = calls.get(i, 0) + 1
    live += 1; peak = max(peak, live)
    await asyncio.sleep(0.05)
    live -= 1
    if i == 99: raise ValueError("boom")
    return {"done": [i]}
def fan(state): return [Send("worker", {"i": i}) for i in state["items"]]
g = StateGraph(S); g.add_node("worker", worker); g.add_conditional_edges(START, fan, ["worker"]); g.add_edge("worker", END)
app = g.compile(checkpointer=None)

class L(TypedDict):
    n: int
def loop(state): return {"n": state["n"] + 1}
lg = StateGraph(L); lg.add_node("loop", loop); lg.add_edge(START, "loop"); lg.add_edge("loop", "loop")
loop_app = lg.compile(checkpointer=None)

async def main():
    out = {}
    with tracing_context(enabled=False):
        r = await app.ainvoke({"items": list(range(8)), "done": []}, {"max_concurrency": 2})
        out["fanout_sorted"] = sorted(r["done"]); out["peak_concurrency_cap2"] = peak
        global calls; calls = {}
        try:
            await app.ainvoke({"items": [1, 99], "done": []}, {"max_concurrency": 2})
        except ValueError:
            out["node_error_propagates"] = True
        out["calls_after_error"] = calls  # no automatic retry by default
        try:
            await loop_app.ainvoke({"n": 0}, {"recursion_limit": 5})
        except GraphRecursionError:
            out["recursion_limit_enforced"] = True
        out["checkpointer_is_none"] = app.checkpointer is None
    print(json.dumps(out))
asyncio.run(main())
