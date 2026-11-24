"""D16F F7-D2/F7-D3 (AR-1124-5): signed activation cannot be bypassed through the environment,
and the runtime revocation channel fails closed.

* L1: the AWS release image (image profile ``aws``) refuses pin-only whatever the environment.
* L2: every variable ECS injects is a trigger on its own; the mode must be explicit.
* Missing, modified and conflicting variables refuse start-up (reason codes only).
* Stale or missing revocation information: not ready, and every run/delegation gets 503.
* L4: one structured start-up line with the mode and triggers, never a value.

No AWS call is made (the activation adapter is built with inert credentials and never used)."""

import base64
import hashlib
import json
import os
import stat
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import httpx
import pytest
from agent_harness.errors import HarnessStartupError
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from panasa_runtime_api import aws_delivery
from panasa_runtime_api.tenant_host import TenantHostApp, TenantRuntimeHost
from tests.test_tenant_host import _env

ARN = "arn:aws:secretsmanager:eu-west-2:111111111111:secret:panasa/tenant-a/revocations"
KEY_ID = "customer-1"


@pytest.fixture(autouse=True)
def _no_aws(monkeypatch: pytest.MonkeyPatch) -> None:
    for name, value in {
        "AWS_ACCESS_KEY_ID": "testing",
        "AWS_SECRET_ACCESS_KEY": "testing",
        "AWS_EC2_METADATA_DISABLED": "true",
    }.items():
        monkeypatch.setenv(name, value)
    monkeypatch.delenv("AWS_SESSION_TOKEN", raising=False)
    monkeypatch.delenv("AWS_PROFILE", raising=False)


@pytest.fixture
def key() -> ec.EllipticCurvePrivateKey:
    return ec.generate_private_key(ec.SECP256R1())


def _signed(tmp: Path, key: ec.EllipticCurvePrivateKey, **extra: str) -> dict[str, str]:
    pem = key.public_key().public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo).decode()
    document = json.dumps(
        {"anchors": [{"key_id": KEY_ID, "algorithm": "ECDSA_P256_SHA256", "public_key_pem": pem}]}
    ).encode()
    path = tmp / "anchors.json"
    path.write_bytes(document)
    os.chmod(path, stat.S_IRUSR | stat.S_IRGRP | stat.S_IROTH)
    settings = {
        "AWS_REGION": "eu-west-2",
        "PANASA_TENANT_ACTIVATION": "signed",
        "PANASA_AWS_ACTIVATIONS_TABLE": "customer-activations",
        "PANASA_TRUST_ANCHORS_FILE": str(path),
        "PANASA_TRUST_ANCHORS_SHA256": hashlib.sha256(document).hexdigest(),
        "PANASA_TRUST_REVOCATIONS_ARN": ARN,
    }
    settings.update(extra)
    return _env(tmp, "tenant-a", **settings)


def _refused(env: dict[str, str]) -> tuple[str, ...]:
    with pytest.raises(HarnessStartupError) as refused:
        TenantRuntimeHost.from_env(env)
    return refused.value.reasons


def _profile(monkeypatch: pytest.MonkeyPatch, tmp: Path, content: bytes) -> None:
    path = tmp / "image-profile"
    path.write_bytes(content)
    monkeypatch.setattr(aws_delivery, "IMAGE_PROFILE_FILE", path)


# --- L1 image profile ---------------------------------------------------------------------


def test_the_aws_release_image_refuses_pin_only_with_every_aws_variable_removed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _profile(monkeypatch, tmp_path, b"aws\n")
    env = _env(tmp_path, "tenant-a")  # explicit pin-only, no ECS, no S3, nothing AWS
    assert "tenant_host_signed_activation_required" in _refused(env)
    assert aws_delivery.signed_required(env, aws_delivery.image_profile()) == ["image_profile"]


def test_a_local_image_with_explicit_pin_only_still_starts(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _profile(monkeypatch, tmp_path, b"local")
    host = TenantRuntimeHost.from_env(_env(tmp_path, "tenant-a"))
    assert host.activation is None and host.revocations is None


@pytest.mark.parametrize("content", [b"", b"AWS", b"prod", b"aws local", b"\xff\xfe"])
def test_an_unknown_image_profile_refuses(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, content: bytes
) -> None:
    _profile(monkeypatch, tmp_path, content)
    assert "tenant_host_image_profile_invalid" in _refused(_env(tmp_path, "tenant-a"))


def test_the_image_profile_location_cannot_be_redirected_by_the_environment() -> None:
    """There is no variable naming the profile file: only the image itself decides."""
    assert all("PROFILE" not in name for name in aws_delivery.HOST_ONLY)
    assert str(aws_delivery.IMAGE_PROFILE_FILE).replace("\\", "/") == "/etc/panasa/image-profile"


# --- L2 explicit mode and independent ECS triggers ----------------------------------------


@pytest.mark.parametrize(
    "trigger",
    [
        {"ECS_CONTAINER_METADATA_URI_V4": "http://169.254.170.2/v4/x"},
        {"ECS_CONTAINER_METADATA_URI": "http://169.254.170.2/v3/x"},
        {"AWS_EXECUTION_ENV": "AWS_ECS_FARGATE"},
        {"AWS_EXECUTION_ENV": "AWS_ECS_EC2"},
        {"AWS_CONTAINER_CREDENTIALS_RELATIVE_URI": "/v2/credentials/x"},
        {"AWS_CONTAINER_CREDENTIALS_FULL_URI": "http://169.254.170.23/v1/credentials"},
    ],
)
def test_each_ecs_injected_variable_alone_refuses_pin_only(
    tmp_path: Path, trigger: dict[str, str]
) -> None:
    assert "tenant_host_signed_activation_required" in _refused(
        _env(tmp_path, "tenant-a", **trigger)
    )


def test_a_non_ecs_execution_environment_is_not_a_trigger(tmp_path: Path) -> None:
    env = _env(tmp_path, "tenant-a", AWS_EXECUTION_ENV="AWS_Lambda_python3.12")
    assert aws_delivery.signed_required(env) == []


@pytest.mark.parametrize("value", [None, ""])
def test_a_missing_activation_mode_refuses(tmp_path: Path, value: str | None) -> None:
    env = _env(tmp_path, "tenant-a")
    if value is None:
        del env["PANASA_TENANT_ACTIVATION"]
    else:
        env["PANASA_TENANT_ACTIVATION"] = value
    assert "tenant_host_activation_mode_missing" in _refused(env)


@pytest.mark.parametrize("value", ["Signed", " signed", "signed ", "PIN-ONLY", "pin_only", "none"])
def test_a_modified_activation_mode_refuses(tmp_path: Path, value: str) -> None:
    assert "tenant_host_activation_invalid" in _refused(
        _env(tmp_path, "tenant-a", PANASA_TENANT_ACTIVATION=value)
    )


# --- conflicting and modified signed-mode settings ----------------------------------------


@pytest.mark.parametrize(
    "setting",
    [
        "PANASA_TRUST_REVOCATIONS_ARN",
        "PANASA_TRUST_REVOCATION_POLL_SECONDS",
        "PANASA_TRUST_REVOCATION_MAX_STALE_SECONDS",
        "PANASA_TRUST_REVOCATION_MIN_SEQUENCE",
    ],
)
def test_revocation_settings_with_pin_only_conflict_and_refuse(
    tmp_path: Path, setting: str
) -> None:
    assert "tenant_host_signed_activation_settings_without_mode" in _refused(
        _env(tmp_path, "tenant-a", **{setting: "1"})
    )


@pytest.mark.parametrize(
    ("change", "reason"),
    [
        ({"PANASA_TRUST_REVOCATIONS_ARN": ""}, "tenant_host_missing:PANASA_TRUST_REVOCATIONS_ARN"),
        (
            {"PANASA_TRUST_REVOCATION_POLL_SECONDS": "5"},
            "tenant_host_trust_revocation_poll_seconds_out_of_bounds",
        ),
        (
            {"PANASA_TRUST_REVOCATION_MAX_STALE_SECONDS": "7200"},
            "tenant_host_trust_revocation_max_stale_seconds_out_of_bounds",
        ),
        (
            {
                "PANASA_TRUST_REVOCATION_POLL_SECONDS": "300",
                "PANASA_TRUST_REVOCATION_MAX_STALE_SECONDS": "500",
            },
            "tenant_host_trust_revocation_max_stale_below_two_polls",
        ),
        (
            {"PANASA_TRUST_REVOCATION_POLL_SECONDS": "soon"},
            "tenant_host_trust_revocation_settings_invalid",
        ),
        (
            {"PANASA_TRUST_REVOCATION_MIN_SEQUENCE": "-1"},
            "tenant_host_trust_revocation_min_sequence_invalid",
        ),
    ],
)
def test_modified_revocation_settings_refuse(
    tmp_path: Path, key: ec.EllipticCurvePrivateKey, change: dict[str, str], reason: str
) -> None:
    assert reason in _refused(_signed(tmp_path, key, **change))


def test_a_malformed_revocation_reference_refuses(
    tmp_path: Path, key: ec.EllipticCurvePrivateKey
) -> None:
    env = _signed(tmp_path, key, PANASA_TRUST_REVOCATIONS_ARN="panasa/tenant-a/revocations")
    assert _refused(env) == ("tenant_host_invalid:PANASA_TRUST_REVOCATIONS_ARN",)


# --- stale revocation information fails closed --------------------------------------------


def _document(key: ec.EllipticCurvePrivateKey, sequence: int, revoked: list[str]) -> bytes:
    payload = json.dumps(
        {
            "format": "panasa.trust-revocations/v1",
            "tenant_id": "tenant-a",
            "sequence": sequence,
            "issued_at": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "expires_at": None,
            "revoked_key_ids": revoked,
        }
    ).encode()
    return json.dumps(
        {
            "payload_b64": base64.b64encode(payload).decode(),
            "key_id": KEY_ID,
            "algorithm": "ECDSA_P256_SHA256",
            "signature_b64": base64.b64encode(
                key.sign(payload, ec.ECDSA(hashes.SHA256()))
            ).decode(),
        }
    ).encode()


class Source:
    def __init__(self) -> None:
        self.raw: bytes | None = None

    async def read(self) -> bytes:
        if self.raw is None:

            class MissingError(Exception):
                reason = "revocation_document_missing"

            raise MissingError
        return self.raw


async def _get(app: Any, path: str, method: str = "GET") -> httpx.Response:
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://tenant") as client:
        return await client.request(method, path)


async def test_until_a_valid_document_is_applied_nothing_runs(
    tmp_path: Path, key: ec.EllipticCurvePrivateKey, capsys: pytest.CaptureFixture[str]
) -> None:
    host = TenantRuntimeHost.from_env(_signed(tmp_path, key))
    source = Source()
    host.revocation_source = source
    app = TenantHostApp(host, recovery_interval=None)
    try:
        assert host.revocation_stale  # nothing applied yet
        assert await host.poll_revocations() == "revocation_document_missing"
        ready = await _get(app, "/ready")
        assert ready.status_code == 503 and ready.json()["detail"] == "trust_revocation_stale"
        run = await _get(app, "/agents/kyc/v1/chat", "POST")
        assert run.status_code == 503 and run.headers["retry-after"] == "1"
        delegation = await _get(app, "/delegations", "POST")
        assert delegation.status_code == 503
        assert (await _get(app, "/health")).status_code == 200  # liveness unaffected

        source.raw = _document(key, 1, [])
        assert await host.poll_revocations() == "applied"
        assert (await _get(app, "/ready")).status_code == 200
        assert (await _get(app, "/agents/kyc/v1/chat", "POST")).status_code == 404  # not active

        source.raw = b"{not json"
        assert await host.poll_revocations() == "revocation_document_malformed"
        assert not host.revocation_stale  # one failure does not un-revoke or go stale at once
        snapshot = host.resources()["trust_revocation"]
        assert snapshot["failures"] == 2 and snapshot["sequence"] == 1
    finally:
        await host.close()
    lines = [json.loads(line) for line in capsys.readouterr().err.splitlines() if line]
    events = [line["event"] for line in lines]
    assert "tenant_host.activation_mode" in events and "trust.revocation_poll.applied" in events
    start = next(line for line in lines if line["event"] == "tenant_host.activation_mode")
    assert start["mode"] == "signed" and start["runtime_revocation"] is True
    assert ARN not in json.dumps(lines) and str(tmp_path) not in json.dumps(lines)


async def test_a_revoked_signing_key_is_reported_and_the_verifier_refuses_it(
    tmp_path: Path, key: ec.EllipticCurvePrivateKey
) -> None:
    host = TenantRuntimeHost.from_env(_signed(tmp_path, key))
    source = Source()
    host.revocation_source = source
    try:
        source.raw = _document(key, 1, [KEY_ID])  # the customer revokes its own key
        assert await host.poll_revocations() == "applied"
        assert host.activation.verifier.revocation_denial(KEY_ID) == "trust_key_revoked"
        source.raw = _document(key, 2, [KEY_ID])  # a revoked key can never sign again
        assert await host.poll_revocations() == "revocation_signature_invalid"
    finally:
        await host.close()


def test_the_start_up_line_records_a_refusal_without_values(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    _refused(_env(tmp_path, "tenant-a", AWS_EXECUTION_ENV="AWS_ECS_FARGATE"))
    lines = [json.loads(line) for line in capsys.readouterr().err.splitlines() if line]
    refusal = next(line for line in lines if line["event"] == "tenant_host.start_refused")
    assert refusal["triggers"] == ["ecs_execution_env"]
    assert "tenant_host_signed_activation_required" in refusal["reasons"]
