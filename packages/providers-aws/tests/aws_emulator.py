"""AWS Emulator test backend (D16-C, 2026-11-15): OPTIONAL, local integration testing only.

Selected with ``AWS_TEST_BACKEND=emulator``; the default (unset or ``moto``) keeps the existing
in-process moto emulation, so the gate and every existing workflow run without the emulator,
Docker image or network. ``real`` is NOT a fixture backend: real-AWS acceptance stays in the
opt-in live modules (``test_*_live.py``) with their own customer configuration.

Emulator mode (each test gets a FRESH emulator: the emulator has no reset route, and moto's
per-test isolation is what the existing tests assume):

* the fixture starts its own container (``panasa-aws-emulator-test-<port>``) from the pinned
  image, waits for its per-run files and the TLS-verified health route, and stops it after
  the test;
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

import ipaddress
import os
import shutil
import socket
import ssl
import subprocess
import tempfile
import time
import urllib.request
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
DEFAULT_TEST_PORT: Final = 9311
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


def files_dir(port: int) -> Path:
    return Path.home() / ".aws" / "emulator" / str(port)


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

    def __init__(self, image: str, port: int) -> None:
        self.image = image
        self.port = port
        self.name = f"panasa-aws-emulator-test-{port}"

    def _docker(self, *args: str, check: bool = True) -> subprocess.CompletedProcess[str]:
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

    def start(self, timeout: float = 60.0) -> EmulatorRun:
        self._docker("image", "inspect", self.image)
        self._docker("rm", "-f", self.name, check=False)  # a crashed earlier run
        shared = Path.home() / ".aws" / "emulator"
        shared.mkdir(parents=True, exist_ok=True)
        self._docker(
            "run", "-d", "--rm", "--name", self.name, "--memory=2g", "--memory-swap=2g",
            "-p", f"127.0.0.1:{self.port}:{self.port}",
            "-v", f"{shared}:/home/emulator/.aws/emulator",
            "-e", "EMULATOR_TELEMETRY=off",
            self.image, "-p", str(self.port), "--idle-timeout", "900",
        )  # fmt: skip
        run_dir = files_dir(self.port)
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

    def stop(self) -> None:
        self._docker("stop", "--time", "10", self.name, check=False)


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
    controller = EmulatorController(
        os.environ.get("PANASA_AWS_EMULATOR_IMAGE", DEFAULT_IMAGE),
        int(os.environ.get("PANASA_AWS_EMULATOR_TEST_PORT", DEFAULT_TEST_PORT)),
    )
    try:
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
