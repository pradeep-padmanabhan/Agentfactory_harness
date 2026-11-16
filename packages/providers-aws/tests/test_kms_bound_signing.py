"""K-1 bound KMS signing (``kms_bound_signing``): exact binding, default-deny key selection,
replay and rollback protection, local verification of every KMS signature, fail-closed audit,
rotation and compromise. KMS is emulated: ``FakeKms`` follows the KMS response shapes of the
pinned SDK model (moto does not support Ed25519 keys); ECDSA is also exercised against moto."""

import base64
import hashlib
import json
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, ed25519
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    PublicFormat,
    load_pem_public_key,
)
from panasa_runtime_core.config import SignatureAlgorithm, canonical_activation_payload
from panasa_runtime_core.contracts.operator_assertion import (
    OperatorAction,
    OperatorAssertionClaims,
    audience,
    encode_payload,
    signing_input,
)
from panasa_runtime_core.registry.descriptors import RuntimeEnvironment

from panasa_providers_aws import _sdk
from panasa_providers_aws.kms_bound_signing import (
    APPROVAL_PURPOSES,
    DOMAINS,
    FileSequenceLedger,
    FileSigningAudit,
    KeyBinding,
    KmsBoundSigner,
    KmsOperatorAssertionSigner,
    Purpose,
    SigningRefusedError,
    canonical_document_payload,
    verify_chain,
)
from tests.aws_emulator import selected_backend
from tests.conftest import ARTIFACT, record_for

ACCOUNT = "123456789012"
REGION = "eu-west-2"
TENANT = ARTIFACT.tenant_id
PROD = RuntimeEnvironment.PRODUCTION
NOW = datetime(2026, 11, 11, 12, 0, tzinfo=UTC)
ISSUER = "panasa-factory:k1test"


def Z(moment: datetime) -> str:  # noqa: N802 - the verifiers' canonical JSON form
    return moment.isoformat().replace("+00:00", "Z")


class ClientError(Exception):
    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.response = {"Error": {"Code": code}}


class FakeKms:
    """KMS as seen by the signer: DescribeKey, GetPublicKey, Sign. Keys are local."""

    def __init__(self, account: str = ACCOUNT, region: str = REGION) -> None:
        self.account, self.region = account, region
        self.keys: dict[str, dict[str, Any]] = {}
        self.sign_calls = 0
        self.fail_with: str | None = None
        self.answer_key: str | None = None
        self.corrupt = False
        self.p1363 = False
        self.foreign: Any = None

    def create(self, spec: str, **meta: Any) -> str:
        arn = f"arn:aws:kms:{self.region}:{self.account}:key/{uuid.uuid4()}"
        private = (
            ed25519.Ed25519PrivateKey.generate()
            if spec == "ECC_NIST_EDWARDS25519"
            else ec.generate_private_key(ec.SECP256R1())
        )
        self.keys[arn] = {"spec": spec, "private": private, "meta": meta}
        return arn

    def describe_key(self, KeyId: str) -> dict[str, Any]:  # noqa: N803 - SDK names
        key = self.keys[KeyId]
        meta = {
            "Arn": KeyId,
            "KeySpec": key["spec"],
            "KeyUsage": "SIGN_VERIFY",
            "KeyState": "Enabled",
            "MultiRegion": False,
            "Origin": "AWS_KMS",
        }
        meta.update(key["meta"])
        return {"KeyMetadata": meta}

    def get_public_key(self, KeyId: str) -> dict[str, Any]:  # noqa: N803
        key = self.keys[KeyId]
        algorithms = ["ED25519_SHA_512", "ED25519_PH_SHA_512"]
        if key["spec"] == "ECC_NIST_P256":
            algorithms = ["ECDSA_SHA_256"]
        der = (
            key["private"]
            .public_key()
            .public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
        )
        return {
            "KeyId": KeyId,
            "KeySpec": key["spec"],
            "KeyUsage": "SIGN_VERIFY",
            "PublicKey": der,
            "SigningAlgorithms": algorithms,
        }

    def sign(self, **kwargs: Any) -> dict[str, Any]:
        self.sign_calls += 1
        if self.fail_with:
            raise ClientError(self.fail_with)
        key = self.keys[kwargs["KeyId"]]
        message = kwargs["Message"]
        if key["spec"] == "ECC_NIST_EDWARDS25519":
            assert kwargs["SigningAlgorithm"] == "ED25519_SHA_512"
            assert kwargs["MessageType"] == "RAW" and len(message) <= 4096
            signature = key["private"].sign(message)
        else:
            assert kwargs["SigningAlgorithm"] == "ECDSA_SHA_256"
            assert kwargs["MessageType"] == "DIGEST" and len(message) == 32
            from cryptography.hazmat.primitives.asymmetric.utils import Prehashed

            private = self.foreign or key["private"]
            signature = private.sign(message, ec.ECDSA(Prehashed(hashes.SHA256())))
            if self.p1363:
                r, s = decode_dss_signature(signature)
                signature = r.to_bytes(32, "big") + s.to_bytes(32, "big")
        if self.corrupt:
            signature = bytes([signature[0]]) + bytes(b ^ 1 for b in signature[1:])
        return {
            "KeyId": self.answer_key or kwargs["KeyId"],
            "Signature": signature,
            "SigningAlgorithm": kwargs["SigningAlgorithm"],
        }


class World:
    def __init__(self, tmp_path: Path) -> None:
        self.kms = FakeKms()
        self.tmp_path = tmp_path
        self.now = NOW
        self.audit_path = tmp_path / "signing-audit.jsonl"
        self.ledger_path = tmp_path / "sequence-ledger.json"
        self.approval_arn = self.kms.create("ECC_NIST_P256")
        self.approval_ed_arn = self.kms.create("ECC_NIST_EDWARDS25519")
        self.factory_arn = self.kms.create("ECC_NIST_EDWARDS25519")
        self.trust_arn = self.kms.create("ECC_NIST_P256")
        self.bindings = [
            KeyBinding(
                "appr-a",
                self.approval_arn,
                Purpose.ACTIVATION,
                TENANT,
                PROD,
                SignatureAlgorithm.ECDSA_P256_SHA256,
            ),
            KeyBinding(
                "chk-a",
                self.approval_arn,
                Purpose.CHECKPOINT,
                TENANT,
                PROD,
                SignatureAlgorithm.ECDSA_P256_SHA256,
            ),
            KeyBinding(
                "td-a",
                self.trust_arn,
                Purpose.TRUST_DOCUMENT,
                TENANT,
                PROD,
                SignatureAlgorithm.ECDSA_P256_SHA256,
            ),
            KeyBinding(
                "man-a",
                self.approval_arn,
                Purpose.DELIVERY_MANIFEST,
                TENANT,
                PROD,
                SignatureAlgorithm.ECDSA_P256_SHA256,
            ),
            KeyBinding(
                "rev-a",
                self.approval_arn,
                Purpose.REVOCATION,
                TENANT,
                PROD,
                SignatureAlgorithm.ECDSA_P256_SHA256,
            ),
            KeyBinding(
                "oa-a",
                self.factory_arn,
                Purpose.OPERATOR_ASSERTION,
                TENANT,
                PROD,
                SignatureAlgorithm.ED25519,
            ),
        ]

    def signer(self, bindings: list[KeyBinding] | None = None, **kwargs: Any) -> KmsBoundSigner:
        kwargs.setdefault("audit", FileSigningAudit(self.audit_path))
        kwargs.setdefault("ledger", FileSequenceLedger(self.ledger_path))
        return KmsBoundSigner(
            self.kms,
            self.bindings if bindings is None else bindings,
            account_id=ACCOUNT,
            region=REGION,
            principal_id="customer-approval-system",
            clock=lambda: self.now,
            **kwargs,
        )

    def public(self, signer: KmsBoundSigner, key_id: str) -> Any:
        return load_pem_public_key(signer.public_key_pem(key_id).encode())


@pytest.fixture
def world(tmp_path: Path) -> World:
    return World(tmp_path)


def checkpoint(sequence: int = 1, **overrides: Any) -> dict[str, Any]:
    document: dict[str, Any] = {
        "checkpoint_schema_version": "1",
        "tenant_id": TENANT,
        "environment": "production",
        "sequence": sequence,
        "issued_at": Z(NOW),
        "valid_until": Z(NOW + timedelta(hours=1)),
        "revocation_digests": ["a" * 64],
        "issuer_ref": "customer-approval",
        "key_id": "chk-a",
    }
    document.update(overrides)
    return document


def manifest(sequence: int = 1, **overrides: Any) -> dict[str, Any]:
    document: dict[str, Any] = {
        "manifest_schema_version": "1",
        "tenant_id": TENANT,
        "environment": "production",
        "channel": "main",
        "sequence": sequence,
        "previous_manifest_digest": None,
        "created_at": Z(NOW),
        "items": [{"name": "item-1.json", "sha256": "b" * 64}],
        "key_id": "man-a",
    }
    document.update(overrides)
    return document


def revocation(**overrides: Any) -> dict[str, Any]:
    document: dict[str, Any] = {
        "revocation_schema_version": "1",
        "tenant_id": TENANT,
        "agent_id": ARTIFACT.agent_id,
        "version": 1,
        "environment": "production",
        "activation_digest": "c" * 64,
        "effective_from": Z(NOW),
        "revoked_by_ref": "customer-approval-1",
        "revoked_at": Z(NOW),
        "reason_code": "withdrawn",
        "key_id": "rev-a",
    }
    document.update(overrides)
    return document


def assertion(kid: str = "oa-a", *, tenant: str = TENANT, **overrides: Any) -> bytes:
    iat = int(NOW.timestamp())
    data: dict[str, Any] = {
        "kid": kid,
        "iss": ISSUER,
        "aud": audience(tenant, ARTIFACT.agent_id),
        "t": tenant,
        "a": ARTIFACT.agent_id,
        "v": 3,
        "sub": "reviewer-1",
        "act": OperatorAction.HITL_DECIDE.value,
        "res": "review-1",
        "dec": "approve",
        "iat": iat,
        "exp": iat + 60,
        "n": uuid.uuid4().hex,
    }
    data.update(overrides)
    return signing_input(encode_payload(OperatorAssertionClaims.model_validate(data)))


def sign_assertion(signer: KmsBoundSigner, message: bytes, **kwargs: Any) -> tuple[str, bytes]:
    params: dict[str, Any] = {
        "issuer": ISSUER,
        "tenant_id": TENANT,
        "environment": PROD,
        "now": NOW.timestamp(),
    }
    params.update(kwargs)
    return signer.sign_operator_assertion(message, **params)


# --- signatures verify with standard verifiers -----------------------------------------


def test_activation_signature_is_der_ecdsa_and_verifies_over_the_exact_bytes(
    world: World,
) -> None:
    signer = world.signer()
    record = record_for(key_id="appr-a")
    signed = signer.sign_activation(record)
    assert signed.algorithm is SignatureAlgorithm.ECDSA_P256_SHA256
    signature = base64.b64decode(signed.signature_b64)
    assert signature[0] == 0x30
    world.public(signer, "appr-a").verify(
        signature, canonical_activation_payload(record), ec.ECDSA(hashes.SHA256())
    )


def test_a_checkpoint_beyond_the_kms_raw_limit_is_signed_with_ecdsa_digest(
    world: World,
) -> None:
    digests = sorted(hashlib.sha256(str(i).encode()).hexdigest() for i in range(200))
    document = checkpoint(revocation_digests=digests)
    payload = canonical_document_payload(Purpose.CHECKPOINT, document)
    assert len(payload) > 4096
    signer = world.signer()
    algorithm, signature_b64 = signer.sign_document(Purpose.CHECKPOINT, document)
    assert algorithm is SignatureAlgorithm.ECDSA_P256_SHA256
    world.public(signer, "chk-a").verify(
        base64.b64decode(signature_b64), payload, ec.ECDSA(hashes.SHA256())
    )


@pytest.mark.parametrize("purpose", sorted(APPROVAL_PURPOSES | {Purpose.TRUST_DOCUMENT}))
def test_k1_d1_customer_items_are_ecdsa_p256_only(world: World, purpose: Purpose) -> None:
    """K1-D1 (approved): Ed25519 is for operator assertions only. An Ed25519 key can never be
    configured for an approval item or a trust document (finding K1-F1: KMS Ed25519 is
    RAW-only, at most 4096 bytes)."""
    with pytest.raises(SigningRefusedError, match="algorithm_not_allowed_for_purpose"):
        world.signer(
            [
                KeyBinding(
                    "ed",
                    world.approval_ed_arn,
                    purpose,
                    TENANT,
                    PROD,
                    SignatureAlgorithm.ED25519,
                )
            ]
        )


def test_ecdsa_items_are_signed_as_a_32_byte_sha256_digest_in_der(world: World) -> None:
    """``MessageType=DIGEST`` with exactly the SHA-256 of the canonical bytes; KMS returns a
    DER ``ECDSA-Sig-Value`` that verifies as ECDSA-SHA256 over the bytes themselves."""
    sent: list[dict[str, Any]] = []
    original = world.kms.sign

    def spy(**kwargs: Any) -> dict[str, Any]:
        sent.append(kwargs)
        return original(**kwargs)

    world.kms.sign = spy  # type: ignore[method-assign]
    signer = world.signer()
    document = checkpoint()
    _, signature_b64 = signer.sign_document(Purpose.CHECKPOINT, document)
    payload = canonical_document_payload(Purpose.CHECKPOINT, document)
    [call] = sent
    assert call["MessageType"] == "DIGEST" and call["SigningAlgorithm"] == "ECDSA_SHA_256"
    assert call["Message"] == hashlib.sha256(payload).digest()
    signature = base64.b64decode(signature_b64)
    r, s = decode_dss_signature(signature)  # parses only as DER
    assert signature[0] == 0x30 and r > 0 and s > 0
    world.public(signer, "chk-a").verify(signature, payload, ec.ECDSA(hashes.SHA256()))


def test_a_raw_r_s_signature_from_kms_is_refused(world: World) -> None:
    """Verifiers accept DER only (C4A-4); a P1363 ``r || s`` answer is never released."""
    world.kms.p1363 = True
    with pytest.raises(SigningRefusedError, match="kms_signature_invalid"):
        world.signer().sign_document(Purpose.CHECKPOINT, checkpoint())


def test_a_signature_by_another_key_is_refused(world: World) -> None:
    """KMS names the right key but the signature is another key's: local verification with
    the pinned public key refuses it (wrong-key rejection)."""
    world.kms.foreign = ec.generate_private_key(ec.SECP256R1())
    with pytest.raises(SigningRefusedError, match="kms_signature_invalid"):
        world.signer().sign_activation(record_for(key_id="appr-a"))
    assert not world.audit_path.exists()


def test_operator_assertion_is_raw_ed25519_over_the_pa1_signing_input(world: World) -> None:
    signer = world.signer()
    message = assertion()
    kid, signature = sign_assertion(signer, message)
    assert kid == "oa-a" and len(signature) == 64
    world.public(signer, "oa-a").verify(signature, message)


def test_document_domains_match_the_decision_authority_golden_vectors() -> None:
    """The same vectors are pinned in decision-authority (test_k1_golden_vectors.py)."""
    assert DOMAINS[Purpose.CHECKPOINT] == b"panasa.revocation-checkpoint.v1\n"
    vectors = {
        Purpose.CHECKPOINT: checkpoint(),
        Purpose.DELIVERY_MANIFEST: manifest(),
        Purpose.REVOCATION: revocation(),
    }
    got = {
        p.value: hashlib.sha256(canonical_document_payload(p, d)).hexdigest()
        for p, d in vectors.items()
    }
    assert got == GOLDEN


GOLDEN = {
    "revocation_checkpoint": "e10b7f0f9ddee5d9ace554b67b04ac3a07f9aff74ee5f6275e69b25a85a2c4d5",
    "delivery_manifest": "c083c136e3e53cd9fed249f76a93098e8d63b4fc01a725c87af73f08f52121e0",
    "activation_revocation": "075cf7ab41f88f711e98ccfae839bc4f3aa0f94a03c1f41449d1e767553d67b1",
}


def test_a_non_canonical_timestamp_or_foreign_field_set_is_refused(world: World) -> None:
    """Found by the golden vectors: ``+00:00`` is not the verifiers' form (``Z``); signing it
    would produce a signature that never verifies."""
    with pytest.raises(SigningRefusedError, match="document_not_canonical"):
        world.signer().sign_document(Purpose.CHECKPOINT, checkpoint(issued_at=NOW.isoformat()))
    with pytest.raises(SigningRefusedError, match="document_fields_mismatch"):
        world.signer().sign_document(Purpose.CHECKPOINT, {**checkpoint(), "extra": 1})
    incomplete = checkpoint()
    del incomplete["issuer_ref"]
    with pytest.raises(SigningRefusedError, match="document_fields_mismatch"):
        world.signer().sign_document(Purpose.CHECKPOINT, incomplete)
    assert world.kms.sign_calls == 0


# --- exact binding -----------------------------------------------------------------------


@pytest.mark.parametrize(
    ("document", "reason"),
    [
        (checkpoint(tenant_id="tenant-other"), "tenant_mismatch"),
        (checkpoint(environment="test"), "environment_mismatch"),
        (checkpoint(key_id="man-a"), "key_purpose_mismatch"),
        (checkpoint(key_id="oa-a"), "key_purpose_mismatch"),
        (checkpoint(key_id="not-configured"), "unknown_key_id"),
        (checkpoint(valid_until=Z(NOW + timedelta(hours=25))), "checkpoint_window"),
        (checkpoint(valid_until=Z(NOW + timedelta(hours=2))), "checkpoint_window"),
        (
            checkpoint(issued_at=Z(NOW - timedelta(hours=1)), valid_until=Z(NOW)),
            "checkpoint_not_issued",
        ),
        (checkpoint(revocation_digests=["b" * 64, "a" * 64]), "not_sorted_unique"),
        (checkpoint(checkpoint_schema_version="2"), "unsupported_schema_version"),
    ],
)
def test_a_checkpoint_outside_its_exact_binding_is_never_signed(
    world: World, document: dict[str, Any], reason: str
) -> None:
    with pytest.raises(SigningRefusedError, match=reason):
        world.signer().sign_document(Purpose.CHECKPOINT, document)
    assert world.kms.sign_calls == 0


def test_an_activation_for_another_tenant_or_environment_is_refused(world: World) -> None:
    signer = world.signer()
    with pytest.raises(SigningRefusedError, match="environment_mismatch"):
        signer.sign_activation(record_for(key_id="appr-a", environment="development"))
    with pytest.raises(SigningRefusedError, match="key_purpose_mismatch"):
        signer.sign_activation(record_for(key_id="oa-a"))
    assert world.kms.sign_calls == 0


def test_the_factory_key_cannot_sign_an_approval_item_and_vice_versa(world: World) -> None:
    signer = world.signer()
    with pytest.raises(SigningRefusedError, match="key_purpose_mismatch"):
        signer.sign_document(Purpose.REVOCATION, revocation(key_id="oa-a"))
    with pytest.raises(SigningRefusedError, match="key_purpose_mismatch"):
        sign_assertion(signer, assertion(kid="appr-a"))
    assert world.kms.sign_calls == 0


@pytest.mark.parametrize(
    ("overrides", "kwargs", "reason"),
    [
        ({"iss": "panasa-factory:other"}, {}, "issuer_mismatch"),
        ({"aud": "runtime:other/agent"}, {}, "audience_mismatch"),
        ({"exp": int(NOW.timestamp()) + 61}, {}, "lifetime_invalid"),
        ({"iat": int(NOW.timestamp()) - 30, "exp": int(NOW.timestamp()) + 30}, {}, "not_issued"),
        ({}, {"tenant_id": "tenant-other"}, "tenant_mismatch"),
        ({}, {"environment": RuntimeEnvironment.TEST}, "environment_mismatch"),
    ],
)
def test_an_operator_assertion_outside_its_binding_is_refused(
    world: World, overrides: dict[str, Any], kwargs: dict[str, Any], reason: str
) -> None:
    with pytest.raises(SigningRefusedError, match=reason):
        sign_assertion(world.signer(), assertion(**overrides), **kwargs)
    assert world.kms.sign_calls == 0


def test_a_non_canonical_or_foreign_signing_input_is_refused(world: World) -> None:
    signer = world.signer()
    payload = assertion().decode()[4:]
    claims = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
    spaced = base64.urlsafe_b64encode(json.dumps(claims).encode()).decode().rstrip("=")
    with pytest.raises(SigningRefusedError, match="assertion_not_canonical"):
        sign_assertion(signer, ("pa1." + spaced).encode())
    for junk in (b"pa2.xyz", b"\xff\xfe", b"pa1.!!!", canonical_activation_payload(record_for())):
        with pytest.raises(SigningRefusedError, match="assertion_invalid"):
            sign_assertion(signer, junk)
    assert world.kms.sign_calls == 0


# --- replay and rollback -----------------------------------------------------------------


def test_the_checkpoint_window_follows_the_decision_authority_max_age(world: World) -> None:
    long = checkpoint(valid_until=Z(NOW + timedelta(hours=6)))
    with pytest.raises(SigningRefusedError, match="checkpoint_window_invalid"):
        world.signer().sign_document(Purpose.CHECKPOINT, long)  # default: 1 h, as the DA
    world.signer(checkpoint_max_window=timedelta(hours=6)).sign_document(Purpose.CHECKPOINT, long)
    with pytest.raises(SigningRefusedError, match="checkpoint_max_window_out_of_range"):
        world.signer(checkpoint_max_window=timedelta(hours=25))


def test_checkpoint_sequences_cannot_roll_back_or_conflict_and_survive_a_restart(
    world: World,
) -> None:
    signer = world.signer()
    signer.sign_document(Purpose.CHECKPOINT, checkpoint(2))
    signer.sign_document(Purpose.CHECKPOINT, checkpoint(2))  # same bytes: idempotent
    with pytest.raises(SigningRefusedError, match="sequence_conflict"):
        signer.sign_document(Purpose.CHECKPOINT, checkpoint(2, revocation_digests=[]))
    restarted = world.signer()  # a new process reads the durable ledger
    with pytest.raises(SigningRefusedError, match="sequence_rollback"):
        restarted.sign_document(Purpose.CHECKPOINT, checkpoint(1))
    with pytest.raises(SigningRefusedError, match="sequence_conflict"):
        restarted.sign_document(Purpose.CHECKPOINT, checkpoint(2, revocation_digests=[]))
    restarted.sign_document(Purpose.CHECKPOINT, checkpoint(3))
    assert world.kms.sign_calls == 3


def test_manifest_sequences_are_per_channel(world: World) -> None:
    signer = world.signer()
    signer.sign_document(Purpose.DELIVERY_MANIFEST, manifest(5))
    signer.sign_document(Purpose.DELIVERY_MANIFEST, manifest(1, channel="second"))
    with pytest.raises(SigningRefusedError, match="sequence_rollback"):
        signer.sign_document(Purpose.DELIVERY_MANIFEST, manifest(4))


def test_the_ledger_is_written_before_kms_so_a_failed_sign_cannot_be_reissued_differently(
    world: World,
) -> None:
    signer = world.signer()
    world.kms.fail_with = "KMSInternalException"
    with pytest.raises(SigningRefusedError, match="KMSInternalException"):
        signer.sign_document(Purpose.CHECKPOINT, checkpoint(1))
    world.kms.fail_with = None
    with pytest.raises(SigningRefusedError, match="sequence_conflict"):
        signer.sign_document(Purpose.CHECKPOINT, checkpoint(1, revocation_digests=[]))
    signer.sign_document(Purpose.CHECKPOINT, checkpoint(1))  # the same bytes: retry works


def test_an_operator_assertion_nonce_is_signed_once(world: World) -> None:
    signer = world.signer()
    message = assertion(n="nonce-" + "1" * 26)
    sign_assertion(signer, message)
    with pytest.raises(SigningRefusedError, match="nonce_reused"):
        sign_assertion(signer, message)


def test_an_unavailable_ledger_refuses_sequenced_signing(world: World) -> None:
    class Broken:
        def last(self, scope: str) -> None:
            raise OSError("disk")

        def record(self, scope: str, sequence: int, digest: str) -> None:
            raise OSError("disk")

    with pytest.raises(SigningRefusedError, match="ledger_unavailable"):
        world.signer(ledger=Broken()).sign_document(Purpose.CHECKPOINT, checkpoint(1))
    assert world.kms.sign_calls == 0


# --- KMS answers are verified before release ---------------------------------------------


def test_a_signature_that_does_not_verify_is_never_released(world: World) -> None:
    world.kms.corrupt = True
    with pytest.raises(SigningRefusedError, match="kms_signature_invalid"):
        world.signer().sign_activation(record_for(key_id="appr-a"))
    with pytest.raises(SigningRefusedError, match="kms_signature_invalid"):
        sign_assertion(world.signer(), assertion())
    assert not world.audit_path.exists()


def test_an_answer_from_another_key_is_refused(world: World) -> None:
    world.kms.answer_key = world.factory_arn
    with pytest.raises(SigningRefusedError, match="kms_key_mismatch"):
        world.signer().sign_activation(record_for(key_id="appr-a"))


def test_kms_access_denied_is_a_reason_code(world: World) -> None:
    world.kms.fail_with = "AccessDeniedException"
    with pytest.raises(SigningRefusedError) as refused:
        world.signer().sign_activation(record_for(key_id="appr-a"))
    assert refused.value.reason == "AccessDeniedException"


# --- configuration: default deny ---------------------------------------------------------


def _binding(world: World, **overrides: Any) -> KeyBinding:
    data: dict[str, Any] = {
        "key_id": "k",
        "key_arn": world.approval_arn,
        "purpose": Purpose.ACTIVATION,
        "tenant_id": TENANT,
        "environment": PROD,
        "algorithm": SignatureAlgorithm.ECDSA_P256_SHA256,
    }
    data.update(overrides)
    return KeyBinding(**data)


@pytest.mark.parametrize(
    ("arn", "reason"),
    [
        (f"arn:aws:kms:{REGION}:{ACCOUNT}:alias/approval", "not_a_single_region_key_arn"),
        (f"arn:aws:kms:{REGION}:{ACCOUNT}:key/mrk-0123456789abcdef0123456789abcdef", "single"),
        (f"arn:aws:kms:{REGION}:210987654321:key/{uuid.uuid4()}", "key_in_another_account"),
        (f"arn:aws:kms:us-east-1:{ACCOUNT}:key/{uuid.uuid4()}", "key_in_another_region"),
        ("approval-key", "not_a_single_region_key_arn"),
    ],
)
def test_cross_account_region_alias_and_multi_region_keys_are_refused(
    world: World, arn: str, reason: str
) -> None:
    with pytest.raises(SigningRefusedError, match=reason):
        world.signer([_binding(world, key_arn=arn)])


def test_an_ecdsa_key_cannot_back_operator_assertions(world: World) -> None:
    with pytest.raises(SigningRefusedError, match="algorithm_not_allowed_for_purpose"):
        world.signer(
            [
                _binding(
                    world,
                    purpose=Purpose.OPERATOR_ASSERTION,
                    algorithm=SignatureAlgorithm.ECDSA_P256_SHA256,
                )
            ]
        )


@pytest.mark.parametrize(
    ("meta", "reason"),
    [
        ({"KeyState": "Disabled"}, "key_not_enabled"),
        ({"MultiRegion": True}, "multi_region_key_not_allowed"),
        ({"Origin": "EXTERNAL"}, "key_origin_not_allowed"),
        ({"KeySpec": "RSA_2048"}, "key_spec_mismatch"),
        ({"KeyUsage": "ENCRYPT_DECRYPT"}, "key_spec_mismatch"),
    ],
)
def test_keys_that_are_not_enabled_single_region_kms_generated_signing_keys_are_refused(
    world: World, meta: dict[str, Any], reason: str
) -> None:
    arn = world.kms.create("ECC_NIST_P256", **meta)
    with pytest.raises(SigningRefusedError, match=reason):
        world.signer([_binding(world, key_arn=arn)])


def test_an_algorithm_that_does_not_match_the_key_spec_is_refused(world: World) -> None:
    with pytest.raises(SigningRefusedError, match="key_spec_mismatch"):
        world.signer(  # an Ed25519 binding on a P-256 key
            [
                _binding(
                    world,
                    purpose=Purpose.OPERATOR_ASSERTION,
                    algorithm=SignatureAlgorithm.ED25519,
                )
            ]
        )


def test_the_kms_public_key_must_equal_the_published_trust_anchor(world: World) -> None:
    other = ec.generate_private_key(ec.SECP256R1()).public_key()
    pem = other.public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo).decode()
    with pytest.raises(SigningRefusedError, match="public_key_differs_from_trust_anchor"):
        world.signer([_binding(world)], expected_public_keys={"k": pem})
    good = world.signer([_binding(world)]).public_key_pem("k")
    world.signer([_binding(world)], expected_public_keys={"k": good})


def test_one_current_key_per_scope_and_unique_key_ids(world: World) -> None:
    with pytest.raises(SigningRefusedError, match="two_current_keys_for_one_scope"):
        world.signer([_binding(world), _binding(world, key_id="k2")])
    with pytest.raises(SigningRefusedError, match="duplicate_key_id"):
        world.signer([_binding(world), _binding(world, state="retired")])
    with pytest.raises(SigningRefusedError, match="no_signing_keys"):
        world.signer([])


# --- rotation and compromise -------------------------------------------------------------


def test_rotation_a_retired_key_never_signs_but_stays_trusted(world: World) -> None:
    new_arn = world.kms.create("ECC_NIST_P256")
    bindings = [
        _binding(world, key_id="old", state="retired"),
        _binding(world, key_id="new", key_arn=new_arn),
    ]
    signer = world.signer(bindings)
    with pytest.raises(SigningRefusedError, match="key_retired"):
        signer.sign_activation(record_for(key_id="old"))
    signer.sign_activation(record_for(key_id="new"))
    anchors = signer.anchor_document(TENANT, PROD)
    assert [a["key_id"] for a in anchors["anchors"]] == ["new", "old"]


def test_compromise_a_removed_key_signs_nothing_and_is_listed_revoked(world: World) -> None:
    new_arn = world.kms.create("ECC_NIST_P256")
    signer = world.signer([_binding(world, key_id="new", key_arn=new_arn)])
    with pytest.raises(SigningRefusedError, match="unknown_key_id"):
        signer.sign_activation(record_for(key_id="k"))
    anchors = signer.anchor_document(TENANT, PROD, revoked_key_ids=["k"])
    assert anchors["revoked_key_ids"] == ["k"]
    assert [a["key_id"] for a in anchors["anchors"]] == ["new"]


def test_anchor_documents_hold_only_approval_keys_of_one_tenant_and_environment(
    world: World,
) -> None:
    document = world.signer().anchor_document(TENANT, PROD)
    assert {a["key_id"] for a in document["anchors"]} == {"appr-a", "chk-a", "man-a", "rev-a"}
    assert all("PRIVATE" not in a["public_key_pem"] for a in document["anchors"])
    assert world.signer().anchor_document("tenant-other", PROD)["anchors"] == []


# --- audit -------------------------------------------------------------------------------


def test_every_signature_is_audited_in_a_hash_chain_without_content(world: World) -> None:
    signer = world.signer()
    signer.sign_activation(record_for(key_id="appr-a"))
    signer.sign_document(Purpose.CHECKPOINT, checkpoint(1))
    sign_assertion(signer, assertion())
    assert verify_chain(world.audit_path) == 3
    text = world.audit_path.read_text(encoding="utf-8")
    assert "a" * 64 not in text  # no checkpoint content
    assert "reviewer-1" not in text  # no assertion subject
    events = [json.loads(line)["event"] for line in text.splitlines()]
    assert [e["purpose"] for e in events] == [
        "activation",
        "revocation_checkpoint",
        "operator_assertion",
    ]
    assert events[1]["sequence"] == 1
    lines = text.splitlines()
    world.audit_path.write_text("\n".join([lines[0], lines[2]]) + "\n", encoding="utf-8")
    with pytest.raises(ValueError, match="audit_chain_broken"):
        verify_chain(world.audit_path)


def test_a_signature_is_withheld_when_audit_cannot_be_written(world: World) -> None:
    class Broken:
        def write(self, event: Any) -> None:
            raise OSError("disk full")

    with pytest.raises(SigningRefusedError, match="audit_unavailable"):
        world.signer(audit=Broken()).sign_activation(record_for(key_id="appr-a"))


# --- the Factory's Signer protocol -------------------------------------------------------


def test_kms_operator_assertion_signer_implements_the_factory_signer(world: World) -> None:
    signer = KmsOperatorAssertionSigner(
        world.signer(),
        issuer=ISSUER,
        tenant_id=TENANT,
        environment=PROD,
        clock=lambda: NOW.timestamp(),
    )
    assert signer.issuer == ISSUER and signer.current_kid == "oa-a"
    message = assertion(kid=signer.current_kid)
    kid, signature = signer.sign(message)
    document = signer.trust_document()
    assert document["issuer"] == ISSUER and set(document["keys"]) == {"oa-a"}
    load_pem_public_key(document["keys"][kid].encode()).verify(signature, message)  # type: ignore[union-attr]
    with pytest.raises(SigningRefusedError, match="no_current_key"):
        KmsOperatorAssertionSigner(
            world.signer(), issuer=ISSUER, tenant_id="tenant-other", environment=PROD
        )


# --- the real SDK shapes (moto, ECDSA) ---------------------------------------------------


def test_an_emulator_that_hashes_a_digest_again_is_caught_by_local_verification(
    settings: Any, tmp_path: Path
) -> None:
    """moto 5.2.2 hashes a ``MessageType=DIGEST`` message a second time (real KMS and the AWS
    Emulator do not).
    Its signature is therefore over other bytes, and the signer's local verification refuses
    to release it. PV-K1 confirms the real single-hash behaviour in the target account."""
    kms = _sdk.client("kms", settings)
    arn = kms.create_key(KeySpec="ECC_NIST_P256", KeyUsage="SIGN_VERIFY")["KeyMetadata"]["Arn"]
    signer = KmsBoundSigner(
        kms,
        [
            KeyBinding(
                "appr-m",
                arn,
                Purpose.ACTIVATION,
                TENANT,
                PROD,
                SignatureAlgorithm.ECDSA_P256_SHA256,
            )
        ],
        account_id=arn.split(":")[4],
        region=REGION,
        audit=FileSigningAudit(tmp_path / "audit.jsonl"),
        ledger=FileSequenceLedger(tmp_path / "ledger.json"),
        principal_id="customer-approval-system",
    )  # the real SDK response shapes are accepted at start-up
    if selected_backend() == "emulator":
        # The AWS Emulator signs DIGEST single-hash, like real KMS: the signature verifies
        # locally and is released and audited. (Still not PV-K1 evidence.)
        assert signer.sign_activation(record_for(key_id="appr-m"))
        assert (tmp_path / "audit.jsonl").exists()
        return
    with pytest.raises(SigningRefusedError, match="kms_signature_invalid"):
        signer.sign_activation(record_for(key_id="appr-m"))
    assert not (tmp_path / "audit.jsonl").exists()
