"""D16F F6 (AR-1123-9, AR-1124-1): signed activation as a DEPLOYMENT INVARIANT of the shared
tenant runtime, and the pinned trust-anchor digest.

F6-D2: pin-only is refused at start-up whenever the host pulls from S3 OR runs under ECS
(two independent triggers). F6-D1: in signed mode the delivered anchor document must match the
SHA-256 the deployer pinned (mandatory under the invariant, optional in local development).
Every refusal is a reason code; no path, digest or document content is echoed. No AWS call is
made: these checks run before any client is used."""

import hashlib
import json
import os
import stat
from pathlib import Path
from typing import Any

import pytest
from agent_harness.errors import HarnessStartupError
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from panasa_runtime_api import aws_delivery
from panasa_runtime_api.tenant_host import TenantRuntimeHost
from tests.test_tenant_host import _env

ECS = {"ECS_CONTAINER_METADATA_URI_V4": "http://169.254.170.2/v4/task-container"}
LEDGER = {  # F7.1 (F71-D1): the revocation ledger replaces the F7 secret channel
    "PANASA_TRUST_LEDGER_BUCKET": "customer-trust-ledger",
    "PANASA_TRUST_LEDGER_BUCKET_OWNER": "222222222222",
}


@pytest.fixture(autouse=True)
def _no_aws(monkeypatch: pytest.MonkeyPatch) -> None:
    """Building the activation adapter creates an SDK client, which resolves credentials: give
    it inert ones so it never looks for instance metadata (the test network guard would refuse
    anyway). No request is ever sent."""
    for name, value in {
        "AWS_ACCESS_KEY_ID": "testing",
        "AWS_SECRET_ACCESS_KEY": "testing",
        "AWS_EC2_METADATA_DISABLED": "true",
    }.items():
        monkeypatch.setenv(name, value)
    monkeypatch.delenv("AWS_SESSION_TOKEN", raising=False)
    monkeypatch.delenv("AWS_PROFILE", raising=False)
    # these tests never read the ledger: a stand-in source keeps them independent of S3
    monkeypatch.setattr(aws_delivery, "ledger_source", lambda env: object())


def _pem() -> str:
    key = ec.generate_private_key(ec.SECP256R1()).public_key()
    return key.public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo).decode()


def _anchors(tmp: Path, name: str = "anchors.json") -> tuple[str, str]:
    """F71-D2: separate activation and revocation authorities (required in AWS)."""
    document = json.dumps(
        {
            "anchors": [
                {
                    "key_id": "customer-act-1",
                    "algorithm": "ECDSA_P256_SHA256",
                    "public_key_pem": _pem(),
                    "usage": ["activation"],
                },
                {
                    "key_id": "customer-rev-1",
                    "algorithm": "ECDSA_P256_SHA256",
                    "public_key_pem": _pem(),
                    "usage": ["revocation"],
                },
            ]
        }
    ).encode()
    path = tmp / name
    path.write_bytes(document)
    os.chmod(path, stat.S_IRUSR | stat.S_IRGRP | stat.S_IROTH)
    return str(path), hashlib.sha256(document).hexdigest()


def _signed(tmp: Path, **extra: str) -> dict[str, str]:
    path, digest = _anchors(tmp)
    settings = {
        "AWS_REGION": "eu-west-2",
        "PANASA_TENANT_ACTIVATION": "signed",
        "PANASA_AWS_ACTIVATIONS_TABLE": "customer-activations",
        "PANASA_TRUST_ANCHORS_FILE": path,
        "PANASA_TRUST_ANCHORS_SHA256": digest,
        **LEDGER,  # F7.1: the revocation ledger is mandatory in signed mode
    }
    settings.update(extra)
    return _env(tmp, "tenant-a", **settings)


def _refused(env: dict[str, str]) -> tuple[str, ...]:
    with pytest.raises(HarnessStartupError) as refused:
        TenantRuntimeHost.from_env(env)
    return refused.value.reasons


async def _started(env: dict[str, str]) -> Any:
    host = TenantRuntimeHost.from_env(env)
    await host.close()
    return host


# --- F6-D2: the invariant -----------------------------------------------------------------


def test_pin_only_is_refused_under_ecs(tmp_path: Path) -> None:
    assert "tenant_host_signed_activation_required" in _refused(_env(tmp_path, "tenant-a", **ECS))


def test_pin_only_is_refused_with_s3_delivery(tmp_path: Path) -> None:
    env = _env(
        tmp_path,
        "tenant-a",
        PANASA_TENANT_DELIVERY="reconcile",
        PANASA_ARTIFACT_STORE="s3",
        PANASA_TENANT_ACTIVATION="pin-only",
    )
    assert "tenant_host_signed_activation_required" in _refused(env)


async def test_local_development_keeps_pin_only(tmp_path: Path) -> None:
    host = await _started(_env(tmp_path, "tenant-a"))
    assert host.activation is None


async def test_signed_mode_under_ecs_with_the_pinned_document_starts(tmp_path: Path) -> None:
    host = await _started(_signed(tmp_path, **ECS))
    assert host.activation is not None and host.activation.verifier is not None
    # host-only settings never reach an agent's composition
    assert not {"PANASA_TRUST_ANCHORS_SHA256", "PANASA_TRUST_ANCHORS_FILE"} & set(host._base)


# --- F6-D1: the pinned anchor digest ------------------------------------------------------


@pytest.mark.parametrize(
    ("change", "reason"),
    [
        ({"PANASA_TRUST_ANCHORS_SHA256": ""}, "tenant_host_trust_anchors_digest_missing"),
        ({"PANASA_TRUST_ANCHORS_SHA256": "ABC"}, "tenant_host_trust_anchors_digest_invalid"),
        ({"PANASA_TRUST_ANCHORS_SHA256": "0" * 64}, "tenant_host_trust_anchors_digest_mismatch"),
    ],
)
def test_the_anchor_document_must_match_the_pin_under_the_invariant(
    tmp_path: Path, change: dict[str, str], reason: str
) -> None:
    reasons = _refused(_signed(tmp_path, **ECS, **change))
    assert reason in reasons
    assert not any("0" * 64 in r or str(tmp_path) in r for r in reasons)  # codes, never values


def test_a_replaced_document_is_refused(tmp_path: Path) -> None:
    """The customer's publisher rewrote the anchors, but the deployer's pin was not changed:
    the two-party change is incomplete, so the host refuses."""
    env = _signed(tmp_path, **ECS)
    other, _ = _anchors(tmp_path, "other.json")
    env["PANASA_TRUST_ANCHORS_FILE"] = other
    assert "tenant_host_trust_anchors_digest_mismatch" in _refused(env)


def test_an_unreadable_or_oversized_document_is_refused(tmp_path: Path) -> None:
    env = _signed(tmp_path, **ECS)
    env["PANASA_TRUST_ANCHORS_FILE"] = str(tmp_path / "missing.json")
    assert "tenant_host_trust_anchors_unreadable" in _refused(env)
    big = tmp_path / "big.json"
    big.write_bytes(b" " * (64 * 1024 + 1))
    env["PANASA_TRUST_ANCHORS_FILE"] = str(big)
    assert "tenant_host_trust_anchors_too_large" in _refused(env)


async def test_locally_the_digest_is_optional_but_still_enforced_when_given(
    tmp_path: Path,
) -> None:
    (tmp_path / "x").mkdir()
    host = await _started(_signed(tmp_path, PANASA_TRUST_ANCHORS_SHA256=""))
    assert host.activation is not None
    assert "tenant_host_trust_anchors_digest_mismatch" in _refused(
        _signed(tmp_path / "x", PANASA_TRUST_ANCHORS_SHA256="1" * 64)
    )


def test_the_digest_pin_without_signed_mode_is_refused(tmp_path: Path) -> None:
    env = _env(tmp_path, "tenant-a", PANASA_TRUST_ANCHORS_SHA256="1" * 64)
    assert "tenant_host_signed_activation_settings_without_mode" in _refused(env)
