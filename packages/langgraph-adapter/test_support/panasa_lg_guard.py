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

import json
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


# --- tracing-on classification -------------------------------------------------------
# With tracing ON every PRODUCTION run must be refused (fail closed). The Harness suite is
# written for runs that execute, so those tests fail. This records, per test, whether the
# engine's refusal fired; the tracing-on session passes ONLY if failures exist and EVERY
# one is explained by that refusal (and no outbound connection was attempted).

CURRENT: list[str] = []
REFUSED: set[str] = set()
FAILED: set[str] = set()
PASSED_WITH_REFUSAL: set[str] = set()


def _record_refusals() -> None:
    from panasa_langgraph_adapter.engine import LangGraphEngine

    original = LangGraphEngine._refuse_tracing_in_production

    def recording(ctx: Any) -> None:
        try:
            original(ctx)
        except Exception:
            if CURRENT:
                REFUSED.add(CURRENT[-1])
            raise

    LangGraphEngine._refuse_tracing_in_production = staticmethod(recording)  # type: ignore[method-assign]


_record_refusals()


def pytest_runtest_logstart(nodeid: str, location: Any) -> None:
    CURRENT.append(nodeid)


def pytest_runtest_logreport(report: pytest.TestReport) -> None:
    if report.failed:
        FAILED.add(report.nodeid)
    elif report.when == "call" and report.passed and report.nodeid in REFUSED:
        PASSED_WITH_REFUSAL.add(report.nodeid)


def classification() -> dict[str, Any]:
    return {
        "failed": len(FAILED),
        "failed_by_production_tracing_refusal": len(FAILED & REFUSED),
        "passed_although_a_run_was_refused": len(PASSED_WITH_REFUSAL),
        "tests_with_a_refusal": len(REFUSED),
        "unexplained_failures": sorted(FAILED - REFUSED),
    }


def pytest_sessionfinish(session: pytest.Session, exitstatus: int) -> None:
    mode = os.environ.get("PANASA_LG_GUARD_TRACING", "off")
    summary = classification()
    print(
        f"\npanasa_lg_guard: engine=langgraph tracing={mode} "
        f"graph_invocations={len(INVOCATIONS)} outbound_attempts={len(ATTEMPTS)}"
    )
    report_path = os.environ.get("PANASA_LG_GUARD_REPORT")
    if report_path:
        with open(report_path, "w", encoding="utf-8") as handle:
            json.dump(
                {
                    "tracing": mode,
                    "graph_invocations": len(INVOCATIONS),
                    "outbound_attempts": len(ATTEMPTS),
                    **summary,
                    "refused_tests": sorted(REFUSED),
                    "failed_tests": sorted(FAILED),
                },
                handle,
                indent=2,
            )
    if ATTEMPTS or not INVOCATIONS:
        session.exitstatus = pytest.ExitCode.TESTS_FAILED
        return
    if mode == "on":
        print(
            "panasa_lg_guard: tracing-on classification "
            f"failed={summary['failed']} "
            f"explained_by_refusal={summary['failed_by_production_tracing_refusal']} "
            f"unexplained={len(summary['unexplained_failures'])} "
            f"refusals_observed={summary['tests_with_a_refusal']}"
        )
        explained = bool(FAILED) and not summary["unexplained_failures"]
        session.exitstatus = pytest.ExitCode.OK if explained else pytest.ExitCode.TESTS_FAILED
