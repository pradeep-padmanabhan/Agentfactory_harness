"""D16F F7-D2 / F7.1 (AR-1124-5, AR-1124-9): signed activation cannot be bypassed through the
environment; the revocation LEDGER is mandatory, fails closed and requires separate signing
authorities in AWS; agents still initialising answer 503, unknown agents 404.

* L1: the AWS release image (image profile ``aws``) refuses pin-only whatever the environment.
* L2: every variable ECS injects is a trigger on its own; the mode must be explicit.
* Missing, modified and conflicting variables refuse start-up (reason codes only).
* F71-D2: AWS signed mode refuses combined-usage anchors and needs both authorities.
* Stale, expired or missing ledger information: not ready, every run/delegation gets 503.
* L4: one structured start-up line with the mode and triggers, never a value.
* D4: 503 ``agent_initializing`` with Retry-After for expected agents; 404 otherwise.

No AWS call is made: the ledger reader is a stand-in, the activation adapter is never used."""

import base64
import hashlib
import json
import os
import stat
import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import httpx
import pytest
from agent_harness.errors import HarnessStartupError
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from panasa_runtime_api import aws_delivery, tenant_host
from panasa_runtime_api.tenant_host import TenantHostApp, TenantRuntimeHost
from tests.test_tenant_host import _env

ACT, REV = "customer-act-1", "customer-rev-1"
LEDGER_ENV = {
    "PANASA_TRUST_LEDGER_BUCKET": "customer-trust-ledger",
    "PANASA_TRUST_LEDGER_BUCKET_OWNER": "222222222222",
}
ECS = {"ECS_CONTAINER_METADATA_URI_V4": "http://169.254.170.2/v4/x"}


@dataclass
class Obj:
    key: str
    version_count: int = 1
    delete_marker: bool = False


@dataclass
class Listing:
    objects: list[Obj]
    complete: bool = True


class LedgerUnavailableError(Exception):
    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


@dataclass
class FakeLedger:
    """Stand-in for the provider's ledger reader; entries are signed customer-side."""

    key: ec.EllipticCurvePrivateKey | None = None
    tenant: str = "tenant-a"
    bodies: dict[str, bytes] = field(default_factory=dict)
    digests: list[str] = field(default_factory=list)
    fail: str | None = None

    def add(self, keys: list[str], *, validity: timedelta = timedelta(hours=24)) -> None:
        assert self.key is not None
        sequence = len(self.digests) + 1
        issued = datetime.now(UTC) - timedelta(seconds=30)
        payload = json.dumps(
            {
                "format": "panasa.trust-revocations/v2",
                "tenant_id": self.tenant,
                "sequence": sequence,
                "previous_sha256": self.digests[-1] if self.digests else None,
                "checkpoint": sequence == 1,
                "issued_at": issued.strftime("%Y-%m-%dT%H:%M:%SZ"),
                "expires_at": (issued + validity).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "revoked_key_ids": keys,
                "revoked_activation_ids": [],
            }
        ).encode()
        self.digests.append(hashlib.sha256(payload).hexdigest())
        signature = self.key.sign(payload, ec.ECDSA(hashes.SHA256()))
        self.bodies[f"revocations/{self.tenant}/{sequence:010d}.json"] = json.dumps(
            {
                "payload_b64": base64.b64encode(payload).decode(),
                "key_id": REV,
                "algorithm": "ECDSA_P256_SHA256",
                "signature_b64": base64.b64encode(signature).decode(),
            }
        ).encode()

    async def fetch(self, tenant: str, keys: list[str]) -> dict[str, bytes]:
        return {k: self.bodies[k] for k in keys}

    async def list(self, tenant: str) -> Listing:  # the provider's method name
        if self.fail is not None:
            raise LedgerUnavailableError(self.fail)
        return Listing([Obj(k) for k in sorted(self.bodies)])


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
    monkeypatch.setattr(aws_delivery, "ledger_source", lambda env: FakeLedger())


@pytest.fixture
def rev_key() -> ec.EllipticCurvePrivateKey:
    return ec.generate_private_key(ec.SECP256R1())


def _pem(key: ec.EllipticCurvePrivateKey) -> str:
    return key.public_key().public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo).decode()


def _anchor(key_id: str, key: ec.EllipticCurvePrivateKey, usage: list[str] | None) -> dict:
    entry: dict[str, Any] = {
        "key_id": key_id,
        "algorithm": "ECDSA_P256_SHA256",
        "public_key_pem": _pem(key),
    }
    if usage is not None:
        entry["usage"] = usage
    return entry


def _signed(
    tmp: Path, rev_key: ec.EllipticCurvePrivateKey, *, usage: str = "separate", **extra: str
) -> dict[str, str]:
    act = ec.generate_private_key(ec.SECP256R1())
    anchors = {
        "separate": [_anchor(ACT, act, ["activation"]), _anchor(REV, rev_key, ["revocation"])],
        "combined": [_anchor(REV, rev_key, None)],
        "activation_only": [_anchor(ACT, act, ["activation"])],
    }[usage]
    document = json.dumps({"anchors": anchors}).encode()
    path = tmp / f"anchors-{uuid.uuid4().hex[:12]}.json"  # read-only: one file per call
    path.write_bytes(document)
    os.chmod(path, stat.S_IRUSR | stat.S_IRGRP | stat.S_IROTH)
    settings = {
        "AWS_REGION": "eu-west-2",
        "PANASA_TENANT_ACTIVATION": "signed",
        "PANASA_AWS_ACTIVATIONS_TABLE": "customer-activations",
        "PANASA_TRUST_ANCHORS_FILE": str(path),
        "PANASA_TRUST_ANCHORS_SHA256": hashlib.sha256(document).hexdigest(),
        **LEDGER_ENV,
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


# --- conflicting and modified ledger settings ---------------------------------------------


@pytest.mark.parametrize("setting", sorted(aws_delivery.REVOCATION_VARIABLES))
def test_ledger_settings_with_pin_only_conflict_and_refuse(tmp_path: Path, setting: str) -> None:
    assert "tenant_host_signed_activation_settings_without_mode" in _refused(
        _env(tmp_path, "tenant-a", **{setting: "1"})
    )


def test_the_retired_secret_channel_is_not_a_revocation_source() -> None:
    assert "PANASA_TRUST_REVOCATIONS_ARN" not in aws_delivery.REVOCATION_VARIABLES
    assert not hasattr(aws_delivery, "revocation_source")


MODIFIED = [
    ({"PANASA_TRUST_LEDGER_BUCKET": ""}, "tenant_host_missing:PANASA_TRUST_LEDGER_BUCKET"),
    (
        {"PANASA_TRUST_LEDGER_BUCKET_OWNER": ""},
        "tenant_host_missing:PANASA_TRUST_LEDGER_BUCKET_OWNER",
    ),
    (
        {"PANASA_TRUST_REVOCATION_POLL_SECONDS": "5"},
        "tenant_host_trust_revocation_poll_seconds_out_of_bounds",
    ),
    (
        {"PANASA_TRUST_REVOCATION_MAX_STALE_SECONDS": "7200"},
        "tenant_host_trust_revocation_max_stale_seconds_out_of_bounds",
    ),
    (
        {"PANASA_TRUST_REVOCATION_MAX_VALIDITY_SECONDS": "60"},
        "tenant_host_trust_revocation_max_validity_seconds_out_of_bounds",
    ),
    (
        {"PANASA_TRUST_LEDGER_CHECKPOINT_INTERVAL": "2"},
        "tenant_host_trust_ledger_checkpoint_interval_out_of_bounds",
    ),
    (
        {"PANASA_TRUST_REVOCATION_POLL_SECONDS": "soon"},
        "tenant_host_trust_revocation_settings_invalid",
    ),
    (
        {"PANASA_TRUST_REVOCATION_MIN_SEQUENCE": "-1"},
        "tenant_host_trust_revocation_min_sequence_invalid",
    ),
]


@pytest.mark.parametrize(("change", "reason"), MODIFIED)
def test_modified_ledger_settings_refuse(
    tmp_path: Path, rev_key: ec.EllipticCurvePrivateKey, change: dict[str, str], reason: str
) -> None:
    assert reason in _refused(_signed(tmp_path, rev_key, **change))


# --- F71-D2 separate signing authorities --------------------------------------------------


def test_aws_signed_mode_refuses_combined_usage_anchors(
    tmp_path: Path, rev_key: ec.EllipticCurvePrivateKey
) -> None:
    assert "tenant_host_trust_anchors_usage_not_separated" in _refused(
        _signed(tmp_path, rev_key, usage="combined", **ECS)
    )


def test_the_combined_usage_switch_is_refused_in_aws(
    tmp_path: Path, rev_key: ec.EllipticCurvePrivateKey
) -> None:
    env = _signed(tmp_path, rev_key, PANASA_TRUST_ANCHORS_ALLOW_COMBINED_USAGE="true", **ECS)
    assert "tenant_host_trust_anchors_combined_usage_forbidden" in _refused(env)


def test_aws_signed_mode_requires_a_revocation_authority(
    tmp_path: Path, rev_key: ec.EllipticCurvePrivateKey
) -> None:
    assert "tenant_host_trust_anchors_no_revocation_authority" in _refused(
        _signed(tmp_path, rev_key, usage="activation_only", **ECS)
    )


async def test_local_combined_usage_needs_the_explicit_switch(
    tmp_path: Path, rev_key: ec.EllipticCurvePrivateKey
) -> None:
    assert "tenant_host_trust_anchors_usage_not_separated" in _refused(
        _signed(tmp_path, rev_key, usage="combined")
    )
    env = _signed(
        tmp_path, rev_key, usage="combined", PANASA_TRUST_ANCHORS_ALLOW_COMBINED_USAGE="true"
    )
    host = TenantRuntimeHost.from_env(env)
    await host.close()


async def test_aws_signed_mode_with_separate_authorities_starts(
    tmp_path: Path, rev_key: ec.EllipticCurvePrivateKey
) -> None:
    host = TenantRuntimeHost.from_env(_signed(tmp_path, rev_key, **ECS))
    assert host.activation.verifier.usage_summary() == {
        "activation": [ACT],
        "revocation": [REV],
        "combined": [],
    }
    await host.close()


# --- the ledger fails closed ----------------------------------------------------------------


async def _get(app: Any, path: str, method: str = "GET") -> httpx.Response:
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://tenant") as client:
        return await client.request(method, path)


async def test_until_a_valid_ledger_is_applied_nothing_runs(
    tmp_path: Path, rev_key: ec.EllipticCurvePrivateKey, capsys: pytest.CaptureFixture[str]
) -> None:
    host = TenantRuntimeHost.from_env(_signed(tmp_path, rev_key))
    ledger = FakeLedger(rev_key, fail="ledger_unavailable")
    host.revocation_source = ledger
    app = TenantHostApp(host, recovery_interval=None)
    try:
        assert host.revocation_stale
        assert await host.poll_revocations() == "ledger_unavailable"
        ready = await _get(app, "/ready")
        assert ready.status_code == 503 and ready.json()["detail"] == "trust_revocation_stale"
        run = await _get(app, "/agents/kyc/v1/chat", "POST")
        assert run.status_code == 503 and run.headers["retry-after"] == "1"
        assert (await _get(app, "/delegations", "POST")).status_code == 503
        assert (await _get(app, "/health")).status_code == 200  # liveness unaffected

        ledger.fail = None
        assert await host.poll_revocations() == "ledger_empty"  # no entry yet: still closed
        ledger.add([])
        assert await host.poll_revocations() == "applied"
        assert (await _get(app, "/ready")).status_code == 200
        assert (await _get(app, "/agents/kyc/v1/chat", "POST")).status_code == 404

        ledger.bodies[f"revocations/tenant-a/{2:010d}.json"] = b"{not json"
        assert await host.poll_revocations() == "revocation_document_malformed"
        assert not host.revocation_stale  # one failure neither un-revokes nor goes stale
        snapshot = host.resources()["trust_revocation"]
        assert snapshot["failures"] == 3 and snapshot["sequence"] == 1
    finally:
        await host.close()
    lines = [json.loads(line) for line in capsys.readouterr().err.splitlines() if line]
    events = [line["event"] for line in lines]
    assert "tenant_host.activation_mode" in events and "trust.revocation_poll.applied" in events
    start = next(line for line in lines if line["event"] == "tenant_host.activation_mode")
    assert start["mode"] == "signed" and start["runtime_revocation"] is True
    assert "customer-trust-ledger" not in json.dumps(lines)
    assert str(tmp_path) not in json.dumps(lines)


async def test_an_expired_document_refuses_runs_even_while_reads_succeed(
    tmp_path: Path, rev_key: ec.EllipticCurvePrivateKey
) -> None:
    host = TenantRuntimeHost.from_env(_signed(tmp_path, rev_key))
    ledger = FakeLedger(rev_key)
    host.revocation_source = ledger
    try:
        ledger.add([], validity=timedelta(seconds=10))  # issued 30 s ago: already expired
        assert await host.poll_revocations() == "applied"
        assert host.revocations.document_expired and host.revocation_stale
        assert host.resources()["trust_revocation"]["document_expired"] is True
        assert await host.poll_revocations() == "unchanged"  # re-reading never extends it
        assert host.revocation_stale
    finally:
        await host.close()


async def test_the_revocation_authority_revokes_the_activation_key(
    tmp_path: Path, rev_key: ec.EllipticCurvePrivateKey
) -> None:
    host = TenantRuntimeHost.from_env(_signed(tmp_path, rev_key))
    ledger = FakeLedger(rev_key)
    host.revocation_source = ledger
    try:
        ledger.add([ACT])
        assert await host.poll_revocations() == "applied"
        verifier = host.activation.verifier
        assert verifier.revocation_denial(ACT) == "trust_key_revoked"
        assert not verifier.trusts(ACT, verifier.anchor_algorithms()[ACT])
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


# --- D4: initialising agents answer 503, unknown agents 404 --------------------------------


async def test_an_expected_agent_initialising_answers_503_and_an_unknown_one_404(
    tmp_path: Path,
) -> None:
    env = _env(tmp_path, "tenant-a")
    (Path(env["PANASA_TENANT_RUNTIME_ROOT"]) / "kyc" / "v1").mkdir(parents=True)
    host = TenantRuntimeHost.from_env(env)
    app = TenantHostApp(host, recovery_interval=None)
    try:
        initialising = await _get(app, "/agents/kyc/v1/chat", "POST")
        assert initialising.status_code == 503
        assert initialising.json() == {"detail": "agent_initializing"}
        assert initialising.headers["retry-after"] == "1"
        assert (await _get(app, "/agents/other/v1/chat", "POST")).status_code == 404
        await host.deactivate("kyc", 1)  # explicitly retired: no longer expected
        assert (await _get(app, "/agents/kyc/v1/chat", "POST")).status_code == 404
    finally:
        await host.close()


async def test_after_the_startup_window_a_prepared_agent_is_not_expected(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    env = _env(tmp_path, "tenant-a")
    (Path(env["PANASA_TENANT_RUNTIME_ROOT"]) / "kyc" / "v1").mkdir(parents=True)
    monkeypatch.setattr(tenant_host, "STARTUP_WINDOW_SECONDS", -1.0)
    host = TenantRuntimeHost.from_env(env)
    app = TenantHostApp(host, recovery_interval=None)
    try:
        assert (await _get(app, "/agents/kyc/v1/chat", "POST")).status_code == 404
    finally:
        await host.close()


async def test_in_reconcile_delivery_only_desired_versions_are_expected(tmp_path: Path) -> None:
    host = TenantRuntimeHost.from_env(_env(tmp_path, "tenant-a"))

    class Reconciler:
        def __init__(self) -> None:
            self.desired: set[tuple[str, int]] | None = {("kyc", 2)}

    host.reconciler = Reconciler()
    try:
        assert host.expected("kyc", 2) and not host.expected("kyc", 1)
    finally:
        await host.close()
