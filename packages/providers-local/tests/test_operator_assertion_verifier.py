"""D16-C D-1: the runtime's Ed25519 verifier and its trust document (public keys only)."""

import json
import time
from pathlib import Path
from typing import Any

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, rsa
from panasa_runtime_core.contracts.operator_assertion import (
    AssertionRefusal,
    OperatorAssertionClaims,
    OperatorAssertionError,
    assemble,
    audience,
    encode_payload,
    signing_input,
)

from panasa_providers_local.operator_assertion import (
    MAX_KEYS,
    TRUST_FILE,
    FileOperatorAssertionVerifier,
)

ISSUER = "panasa-factory:unit"


def _pem(key: Any) -> str:
    public = key.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    return str(public.decode())


def _publish(data: Path, keys: dict[str, Any], issuer: str = ISSUER) -> None:
    document = {"issuer": issuer, "keys": {kid: _pem(k) for kid, k in keys.items()}}
    (data / TRUST_FILE).write_text(json.dumps(document), encoding="utf-8")


def _token(kid: str, key: ed25519.Ed25519PrivateKey, **overrides: Any) -> str:
    now = int(time.time())
    claims = {
        "kid": kid,
        "iss": ISSUER,
        "aud": audience("tenant-a", "agent-a"),
        "t": "tenant-a",
        "a": "agent-a",
        "v": 1,
        "sub": "usr-reviewer",
        "act": "hitl.decide",
        "res": "TAPR-1",
        "dec": "approved",
        "iat": now,
        "exp": now + 60,
        "n": "n" * 24,
        **overrides,
    }
    payload = encode_payload(OperatorAssertionClaims.model_validate(claims))
    return assemble(payload, key.sign(signing_input(payload)))


def _refusal(verifier: FileOperatorAssertionVerifier, token: str | None) -> AssertionRefusal:
    with pytest.raises(OperatorAssertionError) as raised:
        verifier.verify(token, time.time())
    return raised.value.refusal


def test_a_signed_assertion_verifies_and_a_forgery_does_not(tmp_path: Path) -> None:
    key = ed25519.Ed25519PrivateKey.generate()
    _publish(tmp_path, {"k1": key})
    verifier = FileOperatorAssertionVerifier(tmp_path, "tenant-a", "agent-a")
    assert verifier.verify(_token("k1", key), time.time()).sub == "usr-reviewer"
    forged = _token("k1", ed25519.Ed25519PrivateKey.generate())
    assert _refusal(verifier, forged) is AssertionRefusal.INVALID
    assert _refusal(verifier, None) is AssertionRefusal.REQUIRED


def test_rotation_and_retirement_take_effect_without_a_restart(tmp_path: Path) -> None:
    old, new = ed25519.Ed25519PrivateKey.generate(), ed25519.Ed25519PrivateKey.generate()
    _publish(tmp_path, {"k-old": old})
    verifier = FileOperatorAssertionVerifier(tmp_path, "tenant-a", "agent-a")
    assert verifier.verify(_token("k-old", old), time.time())
    _publish(tmp_path, {"k-old": old, "k-new": new})  # rotation: both accepted
    assert verifier.verify(_token("k-new", new), time.time())
    assert verifier.verify(_token("k-old", old), time.time())
    _publish(tmp_path, {"k-new": new})  # retirement
    assert _refusal(verifier, _token("k-old", old)) is AssertionRefusal.INVALID
    assert verifier.verify(_token("k-new", new), time.time())


def test_a_runtime_of_another_tenant_or_agent_refuses_the_assertion(tmp_path: Path) -> None:
    key = ed25519.Ed25519PrivateKey.generate()
    _publish(tmp_path, {"k1": key})
    token = _token("k1", key)
    for tenant, agent in (("tenant-b", "agent-a"), ("tenant-a", "agent-b")):
        other = FileOperatorAssertionVerifier(tmp_path, tenant, agent)
        assert _refusal(other, token) is AssertionRefusal.INVALID


def test_another_deployments_issuer_is_refused(tmp_path: Path) -> None:
    key = ed25519.Ed25519PrivateKey.generate()
    _publish(tmp_path, {"k1": key}, issuer="panasa-factory:other-deployment")
    verifier = FileOperatorAssertionVerifier(tmp_path, "tenant-a", "agent-a")
    assert _refusal(verifier, _token("k1", key)) is AssertionRefusal.INVALID


@pytest.mark.parametrize("case", ["missing", "malformed", "rsa", "private", "too_many", "none"])
def test_an_unusable_trust_document_verifies_nothing(tmp_path: Path, case: str) -> None:
    key = ed25519.Ed25519PrivateKey.generate()
    path = tmp_path / TRUST_FILE
    if case == "malformed":
        path.write_text("{not json", encoding="utf-8")
    elif case == "rsa":
        _publish(tmp_path, {"k1": rsa.generate_private_key(public_exponent=65537, key_size=2048)})
    elif case == "private":  # a private key where a public key belongs
        private = key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        ).decode()
        path.write_text(json.dumps({"issuer": ISSUER, "keys": {"k1": private}}), "utf-8")
    elif case == "too_many":
        keys = {f"k{i}": ed25519.Ed25519PrivateKey.generate() for i in range(MAX_KEYS + 1)}
        _publish(tmp_path, keys)
    elif case == "none":
        path.write_text(json.dumps({"issuer": ISSUER, "keys": {}}), "utf-8")
    verifier = FileOperatorAssertionVerifier(tmp_path, "tenant-a", "agent-a")
    assert _refusal(verifier, _token("k1", key)) is AssertionRefusal.TRUST_UNAVAILABLE
