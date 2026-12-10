"""The full regression gate, run by ONE runner at a time (D16-C, 2026-10-29).

Usage (from the repository root, with the providers-postgres environment, which has asyncpg)::

    packages/providers-postgres/.venv/Scripts/python.exe deploy/local/run_gate.py <evidence-dir>

``--from <package path>`` (for example ``--from packages/providers-postgres``) resumes after a
failure from that package onwards, under the same lock; the log says it is a PARTIAL run.

Steps (unchanged from the gates recorded so far): for every package, ruff, ruff format,
mypy and pytest; then the Harness suite on the LangGraph engine under ``panasa_lg_guard``;
then the tracing-on classification. Output: ``<evidence-dir>/gate_run.txt`` and
``tracing_on_classification.json``.

Why this runner exists:

* **One runner on the shared test cluster.** It holds the cluster lock for the whole gate
  (``panasa_providers_postgres.shared_cluster_lock``) and passes its token only to the test
  processes it starts. A second gate, or any other test run that touches the shared
  cluster, is refused for the duration.
* **No orphans.** On Windows every child runs in a Job Object that is killed when this
  runner exits, however it exits. A killed shell once left a gate running in the background,
  overlapping the next one. On other systems children get their own process group, ended on
  normal exit or termination.
* **Host suspension is detected, not misread.** Python's monotonic clock keeps counting
  through standby and sleep, so a suspended host expires test deadlines and produces failures
  that are not product defects. The runner asks Windows to stay awake while it runs (this does
  not stop a lid close or a user-initiated sleep). A watchdog records every interval in which
  this process could not run for more than 30 s. A gate that fails during a recorded stall
  is reported as **INVALID (host stalled)**, not as a test result.
"""

import ctypes
import json
import os
import shutil
import signal
import subprocess
import sys
import threading
import time
import uuid
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

REPO = Path(__file__).resolve().parents[2]
PACKAGES = (
    "packages/runtime-core",
    "packages/rag-engine",
    "packages/agent-harness",
    "packages/model-gateway",
    "packages/providers-local",
    "packages/providers-aws",
    "packages/langgraph-adapter",
    "runtime",
    "decision-authority",  # D16-C D-B; before control-plane, whose tests start it
    "control-plane",
    "packages/providers-postgres",
)
STALL_SECONDS = 30.0
WINDOWS = sys.platform == "win32"


def _isolation_module() -> Any:
    import importlib.util

    name = "panasa_compose_isolation"
    if name not in sys.modules:
        spec = importlib.util.spec_from_file_location(
            name, REPO / "deploy/local/compose_isolation.py"
        )
        assert spec is not None and spec.loader is not None
        module = importlib.util.module_from_spec(spec)
        sys.modules[name] = module
        spec.loader.exec_module(module)
    return sys.modules[name]


def main(evidence: Path, start: str | None = None) -> int:
    evidence.mkdir(parents=True, exist_ok=True)
    # P2-R1 (AR-20261209-P2R1-CONTINUATION-02 §3): a gate runs ONLY against this run's own
    # disposable stack. Refused, before any database connection or Docker command, without a
    # valid run identity, explicit disposable ports, this run's temporary credentials and an
    # owned stack. The persistent project is snapshotted and checked after every step.
    isolation = _isolation_module()
    try:
        owned = isolation.load(os.environ)
        isolation.verify_owned(owned, allow_empty=False)
        persistent_before = isolation.persistent_snapshot()
    except isolation.IsolationError as error:
        print(f"GATE REFUSED: {error}", flush=True)
        return 5
    (evidence / "persistent_before.txt").write_text(
        "\n".join(persistent_before) + "\n", encoding="utf-8"
    )
    sys.path.insert(0, str(REPO / "packages/providers-postgres/src"))
    sys.path.insert(0, str(REPO / "packages/providers-postgres"))
    from tests.conftest import role_settings

    from panasa_providers_postgres.redaction import scrub_text
    from panasa_providers_postgres.shared_cluster_lock import (
        TOKEN_ENV,
        hold_for_gate,
        lost_reason,
    )

    token = uuid.uuid4().hex
    hold_for_gate(role_settings("postgres", "panasa"), token)  # refuses a second runner
    from panasa_providers_postgres.pytest_redaction import register_local_secret_directory

    # D16F B7-A: every child's output, every report line and every evidence file is scrubbed
    register_local_secret_directory(REPO / "deploy/local/secrets")
    env = {**os.environ, TOKEN_ENV: token, "PYTHONDONTWRITEBYTECODE": "1"}
    env.setdefault("UV_PYTHON_DOWNLOADS", "never")
    env.setdefault("PANASA_CLAMD_TESTS", "required")
    children = _Children(scrub_text)
    watchdog = _Watchdog()
    _keep_awake(True)
    log = (evidence / "gate_run.txt").open("w", encoding="utf-8")

    def say(line: str) -> None:
        line = scrub_text(line)
        print(line, flush=True)
        log.write(line + "\n")
        log.flush()

    uv = os.environ.get("UV") or shutil.which("uv") or str(Path.home() / ".local/bin/uv.exe")
    say(f"runner: token {token[:8]}; started {datetime.now(UTC).isoformat(timespec='seconds')}")
    say(
        f"runner: isolated stack {owned.project} (run {owned.run_id}) pg={owned.pg_port} "
        f"clamd={owned.clamd_port}; persistent objects recorded: {len(persistent_before)}"
    )

    def persistent_snapshot_or_none() -> list[str] | None:
        try:
            return list(isolation.persistent_snapshot())
        except isolation.IsolationError as error:
            say(f"runner: persistent environment could not be read: {error}")
            return None

    def persistent_changed() -> bool:
        if persistent_snapshot_or_none() == persistent_before:
            return False
        say("GATE STOPPED: the persistent environment changed or could not be verified")
        return True

    say(f"runner: cleanup before: {_cleanup(role_settings('postgres', 'panasa'))}")
    failed: str | None = None
    try:
        packages = PACKAGES if start is None else PACKAGES[PACKAGES.index(start) :]
        if start is not None:
            say(f"runner: PARTIAL run from {start} (not a full gate)")
        for package in packages:
            cwd = REPO / package
            for step in (
                ("ruff", "check", "src", "tests"),
                ("ruff", "format", "--check", "src", "tests"),
                ("mypy",),
            ):
                if children.run([uv, "run", "--offline", *step], cwd, env).returncode != 0:
                    failed = f"{step[0]} ({package})"
                    break
            if failed:
                break
            result = children.run(
                [uv, "run", "--offline", "pytest", "-q", "-p", "no:cacheprovider"], cwd, env
            )
            say(f"{Path(package).name}: {_last(result.stdout)}")
            if persistent_changed():
                failed = f"persistent environment modified (after {package})"
                break
            if result.returncode != 0:
                failed = f"pytest ({package})"
                (evidence / f"failure_{Path(package).name}.txt").write_text(
                    result.stdout + result.stderr, encoding="utf-8"
                )
                break
        if not failed:
            failed = _langgraph(children, env, evidence, say)
            if persistent_changed():
                failed = "persistent environment modified (after harness-on-langgraph)"
    finally:
        _keep_awake(False)
        stalls = watchdog.stop()
        children.close()
    say(f"runner: cleanup after: {_cleanup(role_settings('postgres', 'panasa'))}")
    persistent_after = persistent_snapshot_or_none()
    (evidence / "persistent_after.txt").write_text(
        "\n".join(persistent_after or ["<unreadable>"]) + "\n", encoding="utf-8"
    )
    say(f"runner: persistent environment unchanged: {persistent_after == persistent_before}")
    if persistent_after != persistent_before and not failed:
        failed = "persistent environment changed or could not be verified (end of run)"
    for start, seconds in stalls:
        say(f"host stall: {seconds:.0f} s from {start}")
    lost = lost_reason()
    if lost is not None:  # another runner could have used the cluster meanwhile
        say(f"GATE INVALID (cluster lock lost): {lost}; rerun")
        code = 4
    elif failed and stalls:
        say(f"GATE INVALID (host stalled): {failed} failed during a recorded host stall; rerun")
        code = 3
    elif failed:
        say(f"GATE FAILED: {failed}")
        code = 1
    else:
        say("ALL GATES PASSED (including tracing-on)")
        code = 0
    log.close()
    return code


def _cleanup(settings: Any) -> str:
    """Drop disposable test databases left by killed or interrupted runs: ONLY those a test
    harness marked at creation, with a generated test name, never a protected (persistent)
    name, and with no session (``panasa_providers_postgres.disposable``). Never fails the
    gate: a cleanup error is logged."""
    import asyncio

    from panasa_providers_postgres.connection import connect
    from panasa_providers_postgres.disposable import drop_orphans

    async def run() -> dict[str, list[str]]:
        connection = await connect(settings, application_name="gate-cleanup")
        try:
            return await drop_orphans(connection)
        finally:
            await connection.close()

    try:
        result = asyncio.run(run())
    except Exception as error:  # noqa: BLE001 - reported, never fatal
        return f"error ({type(error).__name__})"
    return f"dropped {len(result['dropped'])} {result['dropped']}; kept {result['kept']}"


def _langgraph(children: "_Children", env: dict[str, str], evidence: Path, say: Any) -> str | None:
    harness = REPO / "packages/agent-harness"
    python = str(
        REPO
        / "packages/langgraph-adapter/.venv"
        / ("Scripts/python.exe" if WINDOWS else "bin/python")
    )
    guard = {**env, "PYTHONPATH": str(REPO / "packages/langgraph-adapter/test_support")}
    command = [python, "-m", "pytest", "-q", "-p", "no:cacheprovider", "-p", "panasa_lg_guard"]
    result = children.run(command, harness, guard)
    say(f"harness-on-langgraph: {_grep(result.stdout, 'panasa_lg_guard')} | {_last(result.stdout)}")
    if result.returncode != 0:
        return "harness on langgraph"
    report = evidence / "tracing_on_classification.json"
    traced = {**guard, "PANASA_LG_GUARD_TRACING": "on", "PANASA_LG_GUARD_REPORT": str(report)}
    result = children.run(command, harness, traced)
    say(
        "harness-on-langgraph TRACING=on: "
        f"{_grep(result.stdout, 'tracing-on classification')} | {_last(result.stdout)}"
    )
    if result.returncode != 0:
        return "harness on langgraph tracing-on"
    written = report.read_text(encoding="utf-8")
    report.write_text(children.scrub(written), encoding="utf-8")  # D16F B7-A
    json.loads(report.read_text(encoding="utf-8"))  # the classification was written
    return None


def _last(text: str) -> str:
    lines = [line for line in text.splitlines() if line.strip()]
    return lines[-1] if lines else ""


def _grep(text: str, needle: str) -> str:
    return next((line for line in text.splitlines() if needle in line), "")


class _Children:
    """Every child dies with this runner (Windows: a kill-on-close Job Object)."""

    def __init__(self, scrub: Callable[[str], str] = lambda text: text) -> None:
        self.scrub = scrub
        self._job = _kill_on_close_job() if WINDOWS else None
        self._current: subprocess.Popen[str] | None = None
        if not WINDOWS:
            signal.signal(signal.SIGTERM, lambda *_: sys.exit(143))

    def run(
        self, command: list[str], cwd: Path, env: dict[str, str]
    ) -> subprocess.CompletedProcess[str]:
        process = subprocess.Popen(
            command,
            cwd=cwd,
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
            start_new_session=not WINDOWS,
        )
        if self._job is not None:
            _assign(self._job, process)
        self._current = process
        out, err = process.communicate()
        self._current = None
        # D16F B7-A: credentials never reach a report line or an evidence file
        return subprocess.CompletedProcess(
            command, process.returncode, self.scrub(out or ""), self.scrub(err or "")
        )

    def close(self) -> None:
        if self._current is not None and self._current.poll() is None:
            if sys.platform == "win32":
                self._current.kill()
            else:
                os.killpg(self._current.pid, signal.SIGKILL)
        # Windows: the job handle closes with this process and kills anything left


def _kill_on_close_job() -> Any:
    assert sys.platform == "win32"
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)

    class Basic(ctypes.Structure):
        _fields_ = [
            ("PerProcessUserTimeLimit", ctypes.c_int64),
            ("PerJobUserTimeLimit", ctypes.c_int64),
            ("LimitFlags", ctypes.c_uint32),
            ("MinimumWorkingSetSize", ctypes.c_size_t),
            ("MaximumWorkingSetSize", ctypes.c_size_t),
            ("ActiveProcessLimit", ctypes.c_uint32),
            ("Affinity", ctypes.c_size_t),
            ("PriorityClass", ctypes.c_uint32),
            ("SchedulingClass", ctypes.c_uint32),
        ]

    class Io(ctypes.Structure):
        _fields_ = [
            (name, ctypes.c_uint64)
            for name in (
                "ReadOperationCount",
                "WriteOperationCount",
                "OtherOperationCount",
                "ReadTransferCount",
                "WriteTransferCount",
                "OtherTransferCount",
            )
        ]

    class Extended(ctypes.Structure):
        _fields_ = [
            ("BasicLimitInformation", Basic),
            ("IoInfo", Io),
            ("ProcessMemoryLimit", ctypes.c_size_t),
            ("JobMemoryLimit", ctypes.c_size_t),
            ("PeakProcessMemoryUsed", ctypes.c_size_t),
            ("PeakJobMemoryUsed", ctypes.c_size_t),
        ]

    kernel32.CreateJobObjectW.restype = ctypes.c_void_p
    job = kernel32.CreateJobObjectW(None, None)
    if not job:
        raise OSError(ctypes.get_last_error(), "CreateJobObjectW")
    info = Extended()
    info.BasicLimitInformation.LimitFlags = 0x2000  # JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
    if not kernel32.SetInformationJobObject(
        ctypes.c_void_p(job), 9, ctypes.byref(info), ctypes.sizeof(info)
    ):  # 9: JobObjectExtendedLimitInformation
        raise OSError(ctypes.get_last_error(), "SetInformationJobObject")
    return job


def _assign(job: Any, process: subprocess.Popen[str]) -> None:
    assert sys.platform == "win32"
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    handle = int(process._handle)  # type: ignore[attr-defined]
    if not kernel32.AssignProcessToJobObject(ctypes.c_void_p(job), ctypes.c_void_p(handle)):
        process.kill()
        raise OSError(ctypes.get_last_error(), "AssignProcessToJobObject")


def _keep_awake(on: bool) -> None:
    """Windows: no idle sleep while the gate runs (ES_CONTINUOUS | ES_SYSTEM_REQUIRED). It
    does not prevent a lid close or a user-initiated sleep; the watchdog catches those."""
    if sys.platform == "win32":
        flags = 0x80000000 | (0x00000003 if on else 0)  # SYSTEM + DISPLAY required
        ctypes.windll.kernel32.SetThreadExecutionState(flags)


class _Watchdog:
    """Records every interval in which this process could not run for STALL_SECONDS or
    more (standby, sleep, or a frozen host): a 1 s tick that came back late."""

    def __init__(self) -> None:
        self.stalls: list[tuple[str, float]] = []
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()

    def _run(self) -> None:
        last_mono, last_wall = time.monotonic(), time.time()
        while not self._stop.wait(1.0):
            mono, wall = time.monotonic(), time.time()
            gap = max(mono - last_mono, wall - last_wall)
            if gap >= STALL_SECONDS:
                start = datetime.fromtimestamp(last_wall, UTC).isoformat(timespec="seconds")
                self.stalls.append((start, gap))
            last_mono, last_wall = mono, wall

    def stop(self) -> list[tuple[str, float]]:
        self._stop.set()
        self._thread.join(timeout=5)
        return self.stalls


if __name__ == "__main__":
    if len(sys.argv) not in (2, 4) or (len(sys.argv) == 4 and sys.argv[2] != "--from"):
        print(__doc__)
        sys.exit(2)
    sys.exit(main(Path(sys.argv[1]).resolve(), sys.argv[3] if len(sys.argv) == 4 else None))
