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
import socket
from pathlib import Path
from typing import Any

import pytest

from panasa_providers_aws import _sdk
from panasa_providers_aws.settings import ProviderConfigurationError, load_aws_settings
from panasa_providers_aws.ssm_trust_store import SsmParameterStore, TrustStoreError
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
