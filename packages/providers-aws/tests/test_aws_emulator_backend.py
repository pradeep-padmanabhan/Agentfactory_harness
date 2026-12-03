"""AWS Emulator backend guards and negative tests (D16-C, 2026-11-15).

The first group runs in EVERY mode (no Docker, no network): backend selection never falls back,
the endpoint is loopback TLS only, the account check aborts on a non-emulator account, the
socket guard refuses non-loopback connections, production refuses an endpoint override.

The second group runs only with ``AWS_TEST_BACKEND=emulator``: an unavailable emulator, an
untrusted certificate, wrong credentials, missing resources, unreachable or unimplemented
operations, and an attempt to reach a real AWS host all FAIL clearly. IAM and resource-policy
behaviour the emulator cannot enforce stays in the independent tests (policy documents in
test_trust_audit_s3.py, live acceptance modules)."""

import datetime as dt
import os
import socket
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

import pytest

from panasa_providers_aws import _sdk
from panasa_providers_aws.settings import ProviderConfigurationError, load_aws_settings
from panasa_providers_aws.ssm_trust_store import SsmParameterStore, TrustStoreError
from tests import aws_emulator
from tests.aws_emulator import (
    EmulatorBackendError,
    EmulatorController,
    check_account,
    loopback_only_network,
    selected_backend,
    validate_endpoint,
)

EMULATOR = selected_backend() == "emulator"
emulator_only = pytest.mark.skipif(not EMULATOR, reason="needs AWS_TEST_BACKEND=emulator")


# --- every mode --------------------------------------------------------------------------------


def test_backend_selection_never_falls_back() -> None:
    assert selected_backend({}) == "moto"
    assert selected_backend({"AWS_TEST_BACKEND": "emulator"}) == "emulator"
    with pytest.raises(EmulatorBackendError, match="not a fixture backend"):
        selected_backend({"AWS_TEST_BACKEND": "real"})
    with pytest.raises(EmulatorBackendError, match="unknown"):
        selected_backend({"AWS_TEST_BACKEND": "localstack"})
    with pytest.raises(EmulatorBackendError, match="production"):
        selected_backend({"AWS_TEST_BACKEND": "emulator", "RUNTIME_ENVIRONMENT": "production"})


@pytest.mark.parametrize(
    "endpoint",
    [
        "http://127.0.0.1:9297",
        "https://localhost:9297",
        "https://sts.amazonaws.com",
        "https://10.0.0.5:9297",
        "https://127.0.0.1",
    ],
)
def test_only_a_loopback_tls_endpoint_is_accepted(endpoint: str) -> None:
    with pytest.raises(EmulatorBackendError):
        validate_endpoint(endpoint)


def test_loopback_endpoints_are_accepted() -> None:
    assert validate_endpoint("https://127.0.0.1:9297") == "https://127.0.0.1:9297"
    assert validate_endpoint("https://[::1]:9297")


def test_a_non_emulator_account_aborts() -> None:
    check_account("000000000000")
    with pytest.raises(EmulatorBackendError, match="real AWS"):
        check_account("123456789012")


def test_the_socket_guard_refuses_non_loopback_hosts() -> None:
    with loopback_only_network():
        sock = socket.socket()
        try:
            with pytest.raises(ConnectionRefusedError, match="non-loopback"):
                sock.connect(("52.94.236.248", 443))  # an AWS public address; never reached
        finally:
            sock.close()


def test_production_still_refuses_any_endpoint_override() -> None:
    with pytest.raises(ProviderConfigurationError):
        load_aws_settings(
            {
                "RUNTIME_ENVIRONMENT": "production",
                "AWS_REGION": "eu-west-2",
                "PANASA_AWS_ENDPOINT_URL": "https://127.0.0.1:9297",
            }
        )


def test_a_missing_image_is_a_clear_backend_error() -> None:
    controller = EmulatorController("panasa-aws-emulator:does-not-exist", 9399)
    with pytest.raises(EmulatorBackendError, match="docker"):
        controller.start(timeout=5)


# --- emulator mode only ------------------------------------------------------------------------


@emulator_only
def test_an_unavailable_emulator_fails_clearly(aws: str) -> None:
    dead = load_aws_settings(
        {
            "RUNTIME_ENVIRONMENT": "test",
            "AWS_REGION": "eu-west-2",
            "PANASA_AWS_ENDPOINT_URL": "https://127.0.0.1:1",
        }
    )
    with pytest.raises(Exception, match=r"Could not connect|Connect"):
        _sdk.client("sts", dead).get_caller_identity()


def _self_signed_ca(path: Path) -> None:
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "not the emulator")])
    now = dt.datetime.now(dt.UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now)
        .not_valid_after(now + dt.timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )
    path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))


@emulator_only
def test_an_untrusted_certificate_is_rejected(
    settings: Any, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    other = tmp_path / "other-ca.pem"
    _self_signed_ca(other)
    monkeypatch.setenv("AWS_CA_BUNDLE", str(other))
    with pytest.raises(Exception, match=r"SSL|certificate"):
        _sdk.client("sts", settings).get_caller_identity()


@emulator_only
def test_wrong_credentials_are_rejected(settings: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "AKIAIOSFODNN7EXAMPLE")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY")
    with pytest.raises(Exception) as exc:
        _sdk.client("sts", settings).get_caller_identity()
    assert _sdk.error_code(exc.value) in {"AccessDenied", "InvalidClientTokenId"}


@emulator_only
def test_missing_resources_are_reason_codes(settings: Any) -> None:
    store = SsmParameterStore(
        _sdk.client("ssm", settings), "/panasa/acme-dev/operator-assertion-trust", mode="workload"
    )
    with pytest.raises(TrustStoreError) as exc:
        store.get("/panasa/acme-dev/operator-assertion-trust")
    assert exc.value.reason == "ParameterNotFound"
    with pytest.raises(Exception) as missing:
        _sdk.client("s3", settings).head_object(Bucket="no-such-bucket-panasa", Key="k")
    assert _sdk.error_code(missing.value) in {"404", "NoSuchBucket", "NotFound"}


@emulator_only
def test_s3_control_is_unreachable_and_reported(settings: Any) -> None:
    """S3 Control prefixes the account id to the host: the request cannot reach the
    emulator (documented). It must fail, never be served by anything else."""
    with pytest.raises(Exception, match=r"connect|Connect|resolve|Name"):
        _sdk.client("s3control", settings).list_access_points(AccountId="000000000000")


@emulator_only
def test_a_real_aws_host_is_never_contacted(settings: Any) -> None:
    import botocore.session

    session = botocore.session.get_session()
    client = session.create_client(
        "sts", region_name="eu-west-2", endpoint_url="https://sts.eu-west-2.amazonaws.com"
    )
    with pytest.raises(Exception, match=r"non-loopback|Could not connect|Connect"):
        client.get_caller_identity()


# --- container lifecycle (B1-B4 remediation, AR-20261203-RELEASE-SECURITY-02) --------------------
# The 2026-12-03 emulator run failed one test at setup: the per-test container had a FIXED name,
# `docker stop`/`docker rm -f` errors were ignored, and the next test's `docker run` hit
# "container name already in use". Containers now have unique names, ownership labels and
# per-run file directories; teardown waits until the container is gone and fails otherwise.

EMULATOR_IMAGE = "panasa-aws-emulator:1.0.382"


class _FakeDocker:
    """Records docker CLI calls; `inspect_exists` decides whether `container inspect` finds it."""

    def __init__(self, *, fail_run: bool = False, inspect_exists: bool = False) -> None:
        self.calls: list[tuple[str, ...]] = []
        self.fail_run = fail_run
        self.inspect_exists = inspect_exists

    def __call__(self, *args: str, check: bool = True) -> Any:
        self.calls.append(args)
        code = 0
        if args[0] == "run" and self.fail_run:
            raise EmulatorBackendError("docker run failed: simulated")
        if args[:2] == ("container", "inspect"):
            code = 0 if self.inspect_exists else 1
        return subprocess.CompletedProcess(["docker", *args], code, "", "")


def _controller(monkeypatch: pytest.MonkeyPatch, tmp_path: Path, fake: _FakeDocker) -> Any:
    monkeypatch.setattr(aws_emulator, "STATE_ROOT", tmp_path)
    monkeypatch.setattr(aws_emulator, "_healthy", lambda run_dir, port: True)
    controller = EmulatorController(EMULATOR_IMAGE, 9311)
    monkeypatch.setattr(controller, "_docker", fake)
    return controller


def test_containers_get_unique_names_labels_and_run_directories(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    fake = _FakeDocker()
    a = _controller(monkeypatch, tmp_path, fake)
    b = _controller(monkeypatch, tmp_path, _FakeDocker())
    assert a.name != b.name and a.state_dir != b.state_dir
    assert a.name.startswith("panasa-aws-emulator-test-9311-")
    a.start(timeout=1)
    run = next(c for c in fake.calls if c[0] == "run")
    assert f"{aws_emulator.LABEL_TEST}=1" in run
    assert f"{aws_emulator.LABEL_SESSION}={a.session}" in run
    assert f"{a.state_dir}:/home/emulator/.aws/emulator" in run
    # start never removes anything (in particular never a container by a shared name)
    assert not any(c[0] == "rm" for c in fake.calls)
    a.stop(timeout=1)
    assert not a.state_dir.exists()


def test_a_free_loopback_port_is_used_unless_one_is_pinned() -> None:
    assert 1024 < aws_emulator.free_loopback_port() < 65536
    assert EmulatorController(EMULATOR_IMAGE).port > 1024
    assert EmulatorController(EMULATOR_IMAGE, 9399).port == 9399


def test_a_start_failure_is_raised_once_and_leaves_no_run_directory(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    fake = _FakeDocker(fail_run=True)
    controller = _controller(monkeypatch, tmp_path, fake)
    with pytest.raises(EmulatorBackendError, match="simulated"):
        controller.start(timeout=1)
    assert [c[0] for c in fake.calls].count("run") == 1  # no retry
    assert not controller.state_dir.exists()


def test_teardown_fails_if_the_container_does_not_go_away(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    fake = _FakeDocker()
    controller = _controller(monkeypatch, tmp_path, fake)
    controller.start(timeout=1)
    fake.inspect_exists = True  # stop and the forced removal both "fail"
    with pytest.raises(EmulatorBackendError, match="still exists"):
        controller.stop(timeout=0.5)
    removals = [c for c in fake.calls if c[0] in ("stop", "rm")]
    assert removals and all(c[-1] == controller.name for c in removals)


def test_cleanup_removes_only_containers_of_dead_sessions(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    own = aws_emulator._Session.current()  # this process's real session, created first
    monkeypatch.setattr(aws_emulator, "STATE_ROOT", tmp_path)
    monkeypatch.setattr(aws_emulator, "SESSION_DIR", tmp_path / "sessions")
    (tmp_path / "sessions").mkdir()
    live_other = tmp_path / "sessions" / "liveother.lock"
    live_other.write_bytes(b"\0")
    held = open(live_other, "r+b")  # noqa: SIM115 - another live session holds its lock
    assert aws_emulator._try_lock(held)
    (tmp_path / "sessions" / "deadsession.lock").write_bytes(b"\0")  # owner gone: lock free
    prefix = aws_emulator.NAME_PREFIX
    rows = [
        f"{prefix}1-own\t{own}",
        f"{prefix}2-other\tliveother",
        f"{prefix}3-dead\tdeadsession",
        f"{prefix}4-nolock\tnolocksession",
        "someone-elses-container\tdeadsession",
    ]
    calls: list[tuple[str, ...]] = []

    def fake(*args: str, check: bool = True) -> Any:
        calls.append(args)
        out = "\n".join(rows) if args[:2] == ("ps", "-a") else ""
        return subprocess.CompletedProcess(["docker", *args], 0, out, "")

    monkeypatch.setattr(aws_emulator, "_docker_cli", fake)
    try:
        removed = aws_emulator.cleanup_stale()
    finally:
        held.close()
    assert removed == [f"{prefix}3-dead", f"{prefix}4-nolock"]
    assert [c[-1] for c in calls if c[0] == "rm"] == removed


def test_a_normally_exiting_session_leaves_no_lock_or_run_directory(tmp_path: Path) -> None:
    package = Path(__file__).resolve().parents[1]
    code = (
        "import sys; sys.path.insert(0, '.')\n"
        "from tests import aws_emulator as a\n"
        "s = a._Session.current()\n"
        "(a.STATE_ROOT / 'runs' / s / 'panasa-aws-emulator-test-1-x').mkdir(parents=True)\n"
        "print(a.STATE_ROOT)\n"
    )
    env = {**os.environ, "HOME": str(tmp_path), "USERPROFILE": str(tmp_path)}
    result = subprocess.run(
        [sys.executable, "-c", code], cwd=package, env=env, capture_output=True, text=True
    )
    assert result.returncode == 0, result.stderr
    root = Path(result.stdout.strip())
    assert root.is_relative_to(tmp_path)
    assert not list((root / "sessions").glob("*.lock"))
    assert not any((root / "runs").iterdir())


def _container_exists(name: str) -> bool:
    result = subprocess.run(
        ["docker", "container", "inspect", name], capture_output=True, check=False
    )
    return result.returncode == 0


@emulator_only
def test_a_lingering_container_with_a_test_name_does_not_collide_and_is_not_removed() -> None:
    # The original collision: a container with the old fixed name still exists.
    lingering = "panasa-aws-emulator-test-9311"
    assert not _container_exists(lingering), "refusing to touch an existing container"
    subprocess.run(
        ["docker", "create", "--name", lingering, EMULATOR_IMAGE], capture_output=True, check=True
    )
    try:
        controller = EmulatorController(EMULATOR_IMAGE)
        controller.start()
        controller.stop()
        assert not controller.exists()
        assert _container_exists(lingering)  # another run's container is never touched
    finally:
        subprocess.run(["docker", "rm", "-f", lingering], capture_output=True, check=False)


@emulator_only
def test_the_container_is_removed_after_a_failing_test() -> None:
    controller = EmulatorController(EMULATOR_IMAGE)
    with pytest.raises(RuntimeError, match="test body failed"):
        try:
            controller.start()
            raise RuntimeError("test body failed")
        finally:
            controller.stop()
    assert not controller.exists()


@emulator_only
def test_an_interrupted_session_is_recovered_without_touching_live_sessions() -> None:
    live = EmulatorController(EMULATOR_IMAGE)
    live.start()
    package = Path(__file__).resolve().parents[1]
    code = (
        "import sys, time; sys.path.insert(0, '.')\n"
        "from tests.aws_emulator import EmulatorController as C\n"
        f"c = C({EMULATOR_IMAGE!r}); c.start(); print(c.name, flush=True); time.sleep(600)\n"
    )
    child = subprocess.Popen(
        [sys.executable, "-c", code], cwd=package, stdout=subprocess.PIPE, text=True
    )
    try:
        assert child.stdout is not None
        orphan = child.stdout.readline().strip()
        assert orphan.startswith(aws_emulator.NAME_PREFIX)
        child.kill()  # interruption: no teardown runs in the child
        child.wait(timeout=30)
        assert _container_exists(orphan)
        assert orphan in aws_emulator.cleanup_stale(dry_run=True)
        assert orphan in aws_emulator.cleanup_stale()  # (and any other dead-session container)
        deadline = time.monotonic() + 60
        while time.monotonic() < deadline and _container_exists(orphan):
            time.sleep(0.5)
        assert not _container_exists(orphan)
        assert live.exists()  # the live session's container was not touched
    finally:
        child.kill()
        live.stop()
    assert not live.exists()
