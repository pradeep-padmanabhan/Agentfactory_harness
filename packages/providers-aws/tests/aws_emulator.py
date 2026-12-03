"""AWS Emulator test backend (D16-C, 2026-11-15): OPTIONAL, local integration testing only.

Selected with ``AWS_TEST_BACKEND=emulator``; the default (unset or ``moto``) keeps the existing
in-process moto emulation, so the gate and every existing workflow run without the emulator,
Docker image or network. ``real`` is NOT a fixture backend: real-AWS acceptance stays in the
opt-in live modules (``test_*_live.py``) with their own customer configuration.

Emulator mode (each test gets a FRESH emulator: the emulator has no reset route, and moto's
per-test isolation is what the existing tests assume):

* the fixture starts its own container from the pinned image, waits for its per-run files and
  the TLS-verified health route, and stops it after the test. Each container has a UNIQUE name
  (``panasa-aws-emulator-test-<port>-<id>``), a free loopback port (unless
  ``PANASA_AWS_EMULATOR_TEST_PORT`` pins one), its own run-files directory and ownership labels
  (B1-B4 remediation, AR-20261203-RELEASE-SECURITY-02). Teardown waits until the container is
  really gone and FAILS the test if it is not; it never removes a container by a shared name;
* interruption recovery: ``python tests/aws_emulator.py cleanup`` removes only containers whose
  owning test session is no longer alive (its session lock is free); containers of a running
  session are never touched. Containers also run with ``--rm`` and an idle timeout, so an
  orphan exits and removes itself;
* the endpoint must be ``https://127.0.0.1:<port>`` (loopback, TLS) and is set both on the
  provider settings (``PANASA_AWS_ENDPOINT_URL``) and as the SDK-wide default
  (``AWS_ENDPOINT_URL``), so a client created without settings cannot reach AWS either;
* real-credential variables are removed, the user's AWS config is replaced by an empty file,
  the instance-metadata service is disabled, and only the emulator's run credentials and CA
  certificate are used (TLS verification is never disabled);
* a socket guard refuses every non-loopback connection for the duration of the test;
* STS must report the emulator account ``000000000000``; anything else aborts the session;
* production configuration refuses an endpoint override anyway (``settings``), and the
  backend refuses to run with ``RUNTIME_ENVIRONMENT=production``.

Any failure to provide the emulator is a test FAILURE with a reason, never a skip and never a
fallback to moto or to AWS."""

import atexit
import ipaddress
import json
import os
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import time
import urllib.request
import uuid
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Final

import pytest

BACKEND_VARIABLE: Final = "AWS_TEST_BACKEND"
BACKENDS: Final = frozenset({"moto", "emulator"})
EMULATOR_ACCOUNT: Final = "000000000000"
DEFAULT_IMAGE: Final = "panasa-aws-emulator:1.0.382"
NAME_PREFIX: Final = "panasa-aws-emulator-test-"
LABEL_TEST: Final = "panasa.aws-emulator-test"
LABEL_SESSION: Final = "panasa.aws-emulator-test.session"
STATE_ROOT: Final = Path.home() / ".aws" / "emulator-test"
# Session locks: fixed at import, so a monkeypatched STATE_ROOT can never hide a live session.
SESSION_DIR: Final = STATE_ROOT / "sessions"
REAL_CREDENTIAL_VARIABLES: Final = (
    "AWS_ACCESS_KEY_ID",
    "AWS_SECRET_ACCESS_KEY",
    "AWS_SESSION_TOKEN",
    "AWS_SECURITY_TOKEN",
    "AWS_PROFILE",
    "AWS_DEFAULT_PROFILE",
    "AWS_WEB_IDENTITY_TOKEN_FILE",
    "AWS_ROLE_ARN",
    "AWS_CONTAINER_CREDENTIALS_FULL_URI",
    "AWS_CONTAINER_CREDENTIALS_RELATIVE_URI",
)


class EmulatorBackendError(Exception):
    """The emulator backend was selected but cannot be used safely; never a silent fallback."""


def selected_backend(env: dict[str, str] | None = None) -> str:
    environ = os.environ if env is None else env
    backend = environ.get(BACKEND_VARIABLE, "moto").strip().lower() or "moto"
    if backend == "real":
        raise EmulatorBackendError(
            "AWS_TEST_BACKEND=real is not a fixture backend: real-AWS acceptance runs only in the "
            "opt-in live test modules with customer configuration"
        )
    if backend not in BACKENDS:
        raise EmulatorBackendError(f"unknown {BACKEND_VARIABLE}: {backend!r}")
    if backend == "emulator" and environ.get("RUNTIME_ENVIRONMENT", "").lower() == "production":
        raise EmulatorBackendError("the emulator backend is refused in production")
    return backend


def validate_endpoint(endpoint: str) -> str:
    """Only ``https://<loopback IP>:<port>``: never a host name, never plain HTTP."""
    if not endpoint.startswith("https://"):
        raise EmulatorBackendError("emulator endpoint must use https")
    host_port = endpoint.removeprefix("https://").rstrip("/")
    host, _, port = host_port.rpartition(":")
    try:
        loopback = ipaddress.ip_address(host.strip("[]")).is_loopback
    except ValueError:
        loopback = False
    if not loopback or not port.isdigit():
        raise EmulatorBackendError("emulator endpoint must be a loopback IP address and port")
    return endpoint


def check_account(account: str) -> None:
    if account != EMULATOR_ACCOUNT:
        raise EmulatorBackendError(
            "STS did not report the emulator account: requests may be reaching real AWS"
        )


def free_loopback_port() -> int:
    """A currently free TCP port on 127.0.0.1 (the docker publish fails loudly if it is taken
    in the meantime; it is never retried)."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
        probe.bind(("127.0.0.1", 0))
        return int(probe.getsockname()[1])


def _try_lock(handle: Any) -> bool:
    """Non-blocking exclusive lock on the first byte of an open file (released by the OS when
    the owning process ends, including when it is killed)."""
    try:
        if sys.platform == "win32":
            import msvcrt

            handle.seek(0)
            msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
        else:
            import fcntl

            fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        return True
    except OSError:
        return False


class _Session:
    """One per test process: an id plus a lock file held for the life of the process. A
    container labelled with a session whose lock can be taken belongs to a dead session."""

    _id: str | None = None
    _handle: Any = None

    @classmethod
    def current(cls) -> str:
        if cls._id is None:
            session = uuid.uuid4().hex[:16]
            locks = SESSION_DIR
            locks.mkdir(parents=True, exist_ok=True)
            handle = open(locks / f"{session}.lock", "a+b")  # noqa: SIM115 - held for the process
            handle.write(b"\0")
            handle.flush()
            if not _try_lock(handle):
                handle.close()
                raise EmulatorBackendError("could not lock a fresh emulator test session file")
            cls._id, cls._handle = session, handle
            atexit.register(cls._release)
        return cls._id

    @classmethod
    def _release(cls) -> None:
        """Normal process exit: drop this session's (now empty) run directory and its lock. Any
        container of this session that teardown did not remove becomes a dead-session container
        that ``cleanup_stale`` removes. A killed process skips this; ``cleanup_stale`` recovers."""
        if cls._id is None:
            return
        session, handle = cls._id, cls._handle
        cls._id = cls._handle = None
        shutil.rmtree(STATE_ROOT / "runs" / session, ignore_errors=True)
        handle.close()
        (SESSION_DIR / f"{session}.lock").unlink(missing_ok=True)


def session_alive(session: str) -> bool:
    """True if the session's lock is held by a live process (or the session is this one)."""
    if session == _Session._id:
        return True
    path = SESSION_DIR / f"{session}.lock"
    if not path.is_file():
        return False
    with open(path, "r+b") as handle:
        return not _try_lock(handle)


def _docker_cli(*args: str, check: bool = True) -> subprocess.CompletedProcess[str]:
    if shutil.which("docker") is None:
        raise EmulatorBackendError("docker is not available")
    result = subprocess.run(
        ["docker", *args], capture_output=True, text=True, timeout=120, check=False
    )
    if check and result.returncode != 0:
        raise EmulatorBackendError(
            f"docker {args[0]} failed: {result.stderr.strip()[-300:] or result.returncode}"
        )
    return result


@dataclass(frozen=True)
class EmulatorRun:
    port: int
    endpoint: str
    credentials: Path
    ca: Path


def _healthy(run_dir: Path, port: int) -> bool:
    if not all((run_dir / f).is_file() for f in ("emulator_credentials", "config", "ca.pem")):
        return False
    try:
        context = ssl.create_default_context(cafile=str(run_dir / "ca.pem"))
        with urllib.request.urlopen(
            f"https://127.0.0.1:{port}/__admin/health", context=context, timeout=2
        ) as response:
            return bool(response.read().strip() == b"ok")
    except Exception:
        return False


class EmulatorController:
    """Starts and stops ONE emulator container for one test (docker CLI only)."""

    def __init__(self, image: str, port: int | None = None) -> None:
        self.image = image
        self.port = port if port is not None else free_loopback_port()
        self.session = _Session.current()
        # Unique per container: never shared with another test or another test run.
        self.name = f"{NAME_PREFIX}{self.port}-{uuid.uuid4().hex[:12]}"
        self.state_dir = STATE_ROOT / "runs" / self.session / self.name
        self.started = False

    def _docker(self, *args: str, check: bool = True) -> subprocess.CompletedProcess[str]:
        return _docker_cli(*args, check=check)

    def exists(self) -> bool:
        result = self._docker("container", "inspect", self.name, check=False)
        return result.returncode == 0

    def start(self, timeout: float = 60.0) -> EmulatorRun:
        self._docker("image", "inspect", self.image)
        self.state_dir.mkdir(parents=True, exist_ok=False)
        # No `docker rm -f` here: the name is unique, and a failure to start is never hidden.
        self.started = True
        try:
            self._docker(
                "run", "-d", "--rm", "--name", self.name, "--memory=2g", "--memory-swap=2g",
                "--label", f"{LABEL_TEST}=1", "--label", f"{LABEL_SESSION}={self.session}",
                "-p", f"127.0.0.1:{self.port}:{self.port}",
                "-v", f"{self.state_dir}:/home/emulator/.aws/emulator",
                "-e", "EMULATOR_TELEMETRY=off",
                self.image, "-p", str(self.port), "--idle-timeout", "900",
            )  # fmt: skip
        except EmulatorBackendError:
            self.stop()  # removes a half-created container of THIS name, then the run files
            raise
        run_dir = self.state_dir / str(self.port)
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if _healthy(run_dir, self.port):
                return EmulatorRun(
                    self.port,
                    validate_endpoint(f"https://127.0.0.1:{self.port}"),
                    run_dir / "emulator_credentials",
                    run_dir / "ca.pem",
                )
            time.sleep(0.25)
        logs = self._docker("logs", self.name, check=False)
        self.stop()
        raise EmulatorBackendError(
            f"emulator not ready within {timeout:.0f}s: {(logs.stdout + logs.stderr)[-300:]}"
        )

    def stop(self, timeout: float = 90.0) -> None:
        """Stop and wait until THIS container no longer exists; raise if it is still there.
        Only this controller's own unique name is ever stopped or removed."""
        if not self.started:
            return
        self._docker("stop", "--time", "10", self.name, check=False)
        deadline = time.monotonic() + timeout
        forced = False
        while self.exists():
            if time.monotonic() >= deadline:
                if forced:
                    raise EmulatorBackendError(
                        f"emulator container {self.name} still exists after stop and removal"
                    )
                self._docker("rm", "-f", self.name, check=False)  # own unique name only
                forced, deadline = True, time.monotonic() + timeout
            time.sleep(0.25)
        self.started = False
        shutil.rmtree(self.state_dir, ignore_errors=True)


def cleanup_stale(dry_run: bool = False) -> list[str]:
    """Interruption recovery: remove emulator test containers (and their run-file directories)
    whose owning session is no longer alive. Containers of a live session are never touched."""
    listing = _docker_cli(
        "ps", "-a", "--filter", f"label={LABEL_TEST}=1",
        "--format", "{{.Names}}\t{{.Label \"" + LABEL_SESSION + "\"}}",
    )  # fmt: skip
    removed = []
    for line in listing.stdout.splitlines():
        name, _, session = line.partition("\t")
        if not name.startswith(NAME_PREFIX) or not session or session_alive(session):
            continue
        if not dry_run:
            _docker_cli("rm", "-f", name, check=False)
        removed.append(name)
    if not dry_run and (STATE_ROOT / "runs").is_dir():
        for session_dir in (STATE_ROOT / "runs").iterdir():  # run files of dead sessions only
            if not session_alive(session_dir.name):
                shutil.rmtree(session_dir, ignore_errors=True)
    if not dry_run:
        for lock in SESSION_DIR.glob("*.lock"):
            if not session_alive(lock.stem):
                lock.unlink(missing_ok=True)
    return removed


_REAL_CONNECT = socket.socket.connect
_REAL_CONNECT_EX = socket.socket.connect_ex


def _loopback_only(address: Any) -> None:
    host = address[0] if isinstance(address, tuple) else address
    try:
        allowed = ipaddress.ip_address(str(host).split("%")[0]).is_loopback
    except ValueError:
        allowed = str(host) in {"localhost"}
    if not allowed:
        raise ConnectionRefusedError(f"emulator tests refuse non-loopback connection to {host}")


@contextmanager
def loopback_only_network() -> Iterator[None]:
    def connect(self: socket.socket, address: Any) -> None:
        _loopback_only(address)
        _REAL_CONNECT(self, address)

    def connect_ex(self: socket.socket, address: Any) -> int:
        _loopback_only(address)
        return _REAL_CONNECT_EX(self, address)

    socket.socket.connect = connect  # type: ignore[method-assign]
    socket.socket.connect_ex = connect_ex  # type: ignore[method-assign]
    try:
        yield
    finally:
        socket.socket.connect = _REAL_CONNECT  # type: ignore[method-assign]
        socket.socket.connect_ex = _REAL_CONNECT_EX  # type: ignore[method-assign]


@contextmanager
def emulator_backend(monkeypatch: pytest.MonkeyPatch) -> Iterator[EmulatorRun]:
    """One fresh, guarded emulator for one test."""
    pinned = os.environ.get("PANASA_AWS_EMULATOR_TEST_PORT")
    try:
        controller = EmulatorController(
            os.environ.get("PANASA_AWS_EMULATOR_IMAGE", DEFAULT_IMAGE),
            int(pinned) if pinned else None,
        )
        run = controller.start()
    except EmulatorBackendError as exc:
        pytest.fail(f"AWS_TEST_BACKEND=emulator selected but unavailable: {exc}", pytrace=False)
    empty_config = Path(tempfile.mkdtemp()) / "config"
    empty_config.write_text("", encoding="utf-8")
    try:
        for name in REAL_CREDENTIAL_VARIABLES:
            monkeypatch.delenv(name, raising=False)
        for name, value in {
            "AWS_SHARED_CREDENTIALS_FILE": str(run.credentials),
            "AWS_CONFIG_FILE": str(empty_config),
            "AWS_CA_BUNDLE": str(run.ca),
            "AWS_ENDPOINT_URL": run.endpoint,
            "AWS_EC2_METADATA_DISABLED": "true",
            "AWS_DISABLE_HOST_PREFIX_INJECTION": "true",
        }.items():
            monkeypatch.setenv(name, value)
        with loopback_only_network():
            from panasa_providers_aws import _sdk
            from panasa_providers_aws.settings import load_aws_settings

            sts = _sdk.client(
                "sts",
                load_aws_settings(
                    {
                        "RUNTIME_ENVIRONMENT": "test",
                        "AWS_REGION": "us-east-1",
                        "PANASA_AWS_ENDPOINT_URL": run.endpoint,
                    }
                ),
            )
            try:
                check_account(sts.get_caller_identity()["Account"])
            except EmulatorBackendError as exc:
                pytest.exit(str(exc), returncode=3)
            yield run
    finally:
        controller.stop()
        shutil.rmtree(empty_config.parent, ignore_errors=True)


if __name__ == "__main__":  # interruption recovery (by hand)
    if sys.argv[1:2] not in (["cleanup"], ["cleanup-dry-run"]):
        print("usage: python tests/aws_emulator.py cleanup|cleanup-dry-run", file=sys.stderr)
        sys.exit(2)
    names = cleanup_stale(dry_run=sys.argv[1] == "cleanup-dry-run")
    print(json.dumps({"stale_containers": names}))
