"""§4.2 customer authorisation, without a database: every defect of a signed activation record
is refused; the trust file accepts only customer public keys; the service refuses to start
without trust anchors or a valid environment."""

import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa
from panasa_runtime_core.config.activation import SignedActivationRecord
from panasa_runtime_core.registry.descriptors import RuntimeEnvironment
from panasa_runtime_core.testing.builders import make_artifact

from panasa_decision_authority import __main__ as service
from panasa_decision_authority.activation_trust import (
    ActivationTrust,
    TrustConfigurationError,
    authorised,
)
from tests.world import Customer

TENANT, AGENT, VERSION = "tenant-t", "agent-a", 3
DEFINITION = make_artifact(tenant_id=TENANT, agent_id=AGENT, version=VERSION).definition_hash
RAN_AT = datetime(2026, 3, 1, tzinfo=UTC)


@pytest.fixture
def customer() -> Customer:
    return Customer()


def _trust(tmp_path: Path, document: dict[str, Any]) -> ActivationTrust:
    path = tmp_path / "trust.json"
    path.write_text(json.dumps(document), encoding="utf-8")
    return ActivationTrust.from_file(path)


def _check(trust: ActivationTrust, records: list[str], **overrides: Any) -> bool:
    arguments: dict[str, Any] = {
        "tenant": TENANT,
        "agent": AGENT,
        "version": VERSION,
        "definition_hash": DEFINITION,
        "environment": RuntimeEnvironment.DEVELOPMENT,
        "ran_at": RAN_AT,
        **overrides,
    }
    return authorised(trust, records, **arguments)


def test_a_valid_customer_record_authorises_exactly_its_version(
    customer: Customer, tmp_path: Path
) -> None:
    trust = _trust(tmp_path, customer.trust_document())
    record = customer.signed(TENANT, AGENT, VERSION, DEFINITION)
    assert _check(trust, [record])
    assert not _check(trust, [record], version=VERSION + 1)
    assert not _check(trust, [record], agent="agent-b")
    assert not _check(trust, [record], tenant="tenant-u")
    assert not _check(trust, [])  # no record at all
    assert not _check(trust, [record], ran_at=None)  # unknown execution time


def _forged(customer: Customer, signed: str) -> str:
    document = json.loads(signed)
    document["record"]["approved_by_ref"] = "someone-else"  # signature no longer matches
    return json.dumps(document)


@pytest.mark.parametrize(
    "defect",
    [
        "untrusted_key",
        "revoked_key",
        "forged_signature",
        "wrong_algorithm_for_key",
        "other_definition_hash",
        "other_environment",
        "approved_after_the_work_ran",
        "expired_before_the_work_ran",
        "not_a_record",
    ],
)
def test_every_record_defect_is_refused(customer: Customer, tmp_path: Path, defect: str) -> None:
    trust = _trust(tmp_path, customer.trust_document())
    stranger = ed25519.Ed25519PrivateKey.generate()
    records = {
        "untrusted_key": customer.signed(
            TENANT, AGENT, VERSION, DEFINITION, key=stranger, kid="cust-unknown"
        ),
        "revoked_key": customer.signed(
            TENANT, AGENT, VERSION, DEFINITION, key=customer.revoked_key, kid=customer.revoked_kid
        ),
        "forged_signature": _forged(customer, customer.signed(TENANT, AGENT, VERSION, DEFINITION)),
        "wrong_algorithm_for_key": json.dumps(
            {
                **json.loads(customer.signed(TENANT, AGENT, VERSION, DEFINITION)),
                "algorithm": "ECDSA_P256_SHA256",
            }
        ),
        "other_definition_hash": customer.signed(TENANT, AGENT, VERSION, "sha256:" + "1" * 64),
        "other_environment": customer.signed(
            TENANT, AGENT, VERSION, DEFINITION, environment="production"
        ),
        "approved_after_the_work_ran": customer.signed(
            TENANT, AGENT, VERSION, DEFINITION, approved_at="2026-04-01T00:00:00+00:00"
        ),
        "expired_before_the_work_ran": customer.signed(
            TENANT,
            AGENT,
            VERSION,
            DEFINITION,
            approved_at="2026-01-01T00:00:00+00:00",
            not_after="2026-02-01T00:00:00+00:00",
        ),
        "not_a_record": '{"record": "nonsense"}',
    }
    assert not _check(trust, [records[defect]])
    # one bad record never hides a good one, and a good one is never needed twice
    assert _check(trust, [records[defect], customer.signed(TENANT, AGENT, VERSION, DEFINITION)])


def test_production_and_development_are_separate_approvals(
    customer: Customer, tmp_path: Path
) -> None:
    trust = _trust(tmp_path, customer.trust_document())
    production = customer.signed(TENANT, AGENT, VERSION, DEFINITION, environment="production")
    assert _check(trust, [production], environment=RuntimeEnvironment.PRODUCTION)
    assert not _check(trust, [production], environment=RuntimeEnvironment.DEVELOPMENT)


def test_an_ecdsa_p256_customer_key_is_accepted(tmp_path: Path) -> None:
    key = ec.generate_private_key(ec.SECP256R1())
    pem = key.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    trust = _trust(
        tmp_path,
        {
            "anchors": [
                {"key_id": "ec-1", "algorithm": "ECDSA_P256_SHA256", "public_key_pem": pem.decode()}
            ]
        },
    )
    customer = Customer()
    signed = json.loads(customer.signed(TENANT, AGENT, VERSION, DEFINITION, kid="ec-1"))
    record = SignedActivationRecord.model_validate(signed).record
    import base64

    from cryptography.hazmat.primitives import hashes
    from panasa_runtime_core.config.activation import canonical_activation_payload

    der = key.sign(canonical_activation_payload(record), ec.ECDSA(hashes.SHA256()))
    signed["algorithm"] = "ECDSA_P256_SHA256"
    signed["signature_b64"] = base64.b64encode(der).decode()
    assert _check(trust, [json.dumps(signed)])


def _pem(key: Any, private: bool = False) -> str:
    if private:
        return key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        ).decode()
    return (
        key.public_key()
        .public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
        .decode()
    )


@pytest.mark.parametrize(
    "document, reason",
    [
        ({"anchors": []}, "no_anchors"),
        ({"anchors": [{"key_id": "k"}]}, "invalid_anchor"),
        (
            {
                "anchors": [
                    {
                        "key_id": "k",
                        "algorithm": "ED25519",
                        "public_key_pem": _pem(ed25519.Ed25519PrivateKey.generate(), True),
                    }
                ]
            },
            "private_key_not_allowed",
        ),
        (
            {
                "anchors": [
                    {
                        "key_id": "k",
                        "algorithm": "ECDSA_P256_SHA256",
                        "public_key_pem": _pem(ed25519.Ed25519PrivateKey.generate()),
                    }
                ]
            },
            "key_type_does_not_match_algorithm",
        ),
        (
            {
                "anchors": [
                    {
                        "key_id": "k",
                        "algorithm": "ED25519",
                        "public_key_pem": _pem(
                            rsa.generate_private_key(public_exponent=65537, key_size=2048)
                        ),
                    }
                ]
            },
            "key_type_does_not_match_algorithm",
        ),
        (
            {"anchors": [{"key_id": "k", "algorithm": "RSA", "public_key_pem": "x"}]},
            "unknown_algorithm",
        ),
        ({"anchors": [], "extra": 1}, "invalid_activation_trust"),
    ],
)
def test_the_trust_file_accepts_only_customer_public_keys(
    tmp_path: Path, document: dict[str, Any], reason: str
) -> None:
    with pytest.raises(TrustConfigurationError, match=reason):
        _trust(tmp_path, document)


def test_a_missing_trust_file_is_refused(tmp_path: Path) -> None:
    with pytest.raises(TrustConfigurationError, match="activation_trust_unreadable"):
        ActivationTrust.from_file(tmp_path / "absent.json")


def _service_env(tmp_path: Path, customer: Customer, **overrides: str) -> dict[str, str]:
    files = {}
    for name in ("trust", "cert", "key", "ca"):
        files[name] = tmp_path / name
        files[name].write_text("x", encoding="utf-8")
    activation = tmp_path / "activation_trust.json"
    activation.write_text(json.dumps(customer.trust_document()), encoding="utf-8")
    return {
        "PANASA_DA_TENANT": "t",
        "PANASA_DA_PORT": "1",
        "PANASA_DA_TRUST_FILE": str(files["trust"]),
        "PANASA_DA_TLS_CERT": str(files["cert"]),
        "PANASA_DA_TLS_KEY": str(files["key"]),
        "PANASA_DA_CLIENT_CA": str(files["ca"]),
        "PANASA_DA_ACTIVATION_TRUST": str(activation),
        "PANASA_DA_ENVIRONMENT": "development",
        **overrides,
    }


def test_the_service_refuses_to_start_without_customer_trust(
    customer: Customer, tmp_path: Path
) -> None:
    env = _service_env(tmp_path, customer)
    assert service.preflight(env) is None
    missing = {k: v for k, v in env.items() if k != "PANASA_DA_ACTIVATION_TRUST"}
    assert service.preflight(missing) == "missing PANASA_DA_ACTIVATION_TRUST"
    no_environment = {k: v for k, v in env.items() if k != "PANASA_DA_ENVIRONMENT"}
    assert service.preflight(no_environment) == "missing PANASA_DA_ENVIRONMENT"
    assert service.preflight({**env, "PANASA_DA_ENVIRONMENT": "staging"}) == (
        "panasa_da_environment_invalid"
    )
    (tmp_path / "activation_trust.json").write_text('{"anchors": []}', encoding="utf-8")
    assert service.preflight(env) == "activation_trust:no_anchors"
