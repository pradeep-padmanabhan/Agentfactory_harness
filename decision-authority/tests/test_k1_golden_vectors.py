"""K-1 golden vectors (D16-C, 2026-11-11): the customer-side KMS signer in providers-aws
(``kms_bound_signing.canonical_document_payload``) must produce the EXACT bytes this service
verifies. The packages share no code (F8), so both pin the same SHA-256 of the same items:
``packages/providers-aws/tests/test_kms_bound_signing.py`` (``GOLDEN``)."""

import hashlib
from datetime import UTC, datetime, timedelta

from panasa_decision_authority.activation_revocation import (
    ActivationRevocation,
    canonical_revocation_payload,
)
from panasa_decision_authority.delivery import DeliveryManifest, canonical_manifest_payload
from panasa_decision_authority.revocation_readiness import (
    RevocationCheckpoint,
    canonical_checkpoint_payload,
)

NOW = datetime(2026, 11, 11, 12, 0, tzinfo=UTC)

GOLDEN = {
    "revocation_checkpoint": "e10b7f0f9ddee5d9ace554b67b04ac3a07f9aff74ee5f6275e69b25a85a2c4d5",
    "delivery_manifest": "c083c136e3e53cd9fed249f76a93098e8d63b4fc01a725c87af73f08f52121e0",
    "activation_revocation": "075cf7ab41f88f711e98ccfae839bc4f3aa0f94a03c1f41449d1e767553d67b1",
}


def _sha(payload: bytes) -> str:
    return hashlib.sha256(payload).hexdigest()


def test_the_kms_signers_bytes_are_the_bytes_this_service_verifies() -> None:
    checkpoint = RevocationCheckpoint.model_validate(
        {
            "tenant_id": "tenant-a",
            "environment": "production",
            "sequence": 1,
            "issued_at": NOW.isoformat(),
            "valid_until": (NOW + timedelta(hours=1)).isoformat(),
            "revocation_digests": ["a" * 64],
            "issuer_ref": "customer-approval",
            "key_id": "chk-a",
        }
    )
    manifest = DeliveryManifest.model_validate(
        {
            "tenant_id": "tenant-a",
            "environment": "production",
            "channel": "main",
            "sequence": 1,
            "previous_manifest_digest": None,
            "created_at": NOW.isoformat(),
            "items": [{"name": "item-1.json", "sha256": "b" * 64}],
            "key_id": "man-a",
        }
    )
    revocation = ActivationRevocation.model_validate(
        {
            "tenant_id": "tenant-a",
            "agent_id": "agent-a",
            "version": 1,
            "environment": "production",
            "activation_digest": "c" * 64,
            "effective_from": NOW.isoformat(),
            "revoked_by_ref": "customer-approval-1",
            "revoked_at": NOW.isoformat(),
            "reason_code": "withdrawn",
            "key_id": "rev-a",
        }
    )
    assert {
        "revocation_checkpoint": _sha(canonical_checkpoint_payload(checkpoint)),
        "delivery_manifest": _sha(canonical_manifest_payload(manifest)),
        "activation_revocation": _sha(canonical_revocation_payload(revocation)),
    } == GOLDEN


def _anchor_file(tmp_path, key_id, algorithm, public_key):  # type: ignore[no-untyped-def]
    """The anchor document shape ``KmsBoundSigner.anchor_document`` produces."""
    import json

    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

    pem = public_key.public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo).decode()
    path = tmp_path / "anchors.json"
    path.write_text(
        json.dumps(
            {
                "anchors": [{"key_id": key_id, "algorithm": algorithm, "public_key_pem": pem}],
                "revoked_key_ids": [],
            }
        ),
        encoding="utf-8",
    )
    return path


def _large_checkpoint() -> RevocationCheckpoint:
    digests = sorted(hashlib.sha256(str(i).encode()).hexdigest() for i in range(200))
    return RevocationCheckpoint.model_validate(
        {
            "tenant_id": "tenant-a",
            "environment": "production",
            "sequence": 7,
            "issued_at": NOW.isoformat(),
            "valid_until": (NOW + timedelta(hours=1)).isoformat(),
            "revocation_digests": digests,
            "issuer_ref": "customer-approval",
            "key_id": "chk-kms",
        }
    )


def test_a_kms_digest_mode_ecdsa_checkpoint_verifies_in_this_service(tmp_path) -> None:  # type: ignore[no-untyped-def]
    """KMS ``ECDSA_SHA_256`` with ``MessageType=DIGEST`` signs the SHA-256 the caller computed;
    that is ECDSA-SHA256 over the bytes themselves, so the verifier is unchanged and a
    checkpoint beyond KMS's 4096-byte RAW limit is still verifiable (K-1)."""
    import base64

    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives.asymmetric.utils import Prehashed
    from panasa_runtime_core.config.activation import SignatureAlgorithm
    from panasa_runtime_core.registry.descriptors import RuntimeEnvironment

    from panasa_decision_authority.activation_trust import ActivationTrust
    from panasa_decision_authority.revocation_readiness import (
        SignedRevocationCheckpoint,
        checkpoint_defects,
    )

    private = ec.generate_private_key(ec.SECP256R1())
    trust = ActivationTrust.from_file(
        _anchor_file(tmp_path, "chk-kms", "ECDSA_P256_SHA256", private.public_key())
    )
    checkpoint = _large_checkpoint()
    payload = canonical_checkpoint_payload(checkpoint)
    assert len(payload) > 4096
    digest = hashlib.sha256(payload).digest()  # what the KMS caller sends
    signature = private.sign(digest, ec.ECDSA(Prehashed(hashes.SHA256())))
    signed = SignedRevocationCheckpoint(
        checkpoint=checkpoint,
        algorithm=SignatureAlgorithm.ECDSA_P256_SHA256,
        signature_b64=base64.b64encode(signature).decode(),
    )
    assert (
        checkpoint_defects(
            trust,
            signed.model_dump_json(),
            tenant="tenant-a",
            environment=RuntimeEnvironment.PRODUCTION,
        )
        == []
    )
    # a double-hashed signature (the emulator's behaviour) does NOT verify here either
    wrong = private.sign(hashlib.sha256(digest).digest(), ec.ECDSA(Prehashed(hashes.SHA256())))
    forged = signed.model_copy(update={"signature_b64": base64.b64encode(wrong).decode()})
    assert checkpoint_defects(
        trust,
        forged.model_dump_json(),
        tenant="tenant-a",
        environment=RuntimeEnvironment.PRODUCTION,
    ) == ["signature_untrusted_or_invalid"]


def test_a_checkpoint_window_longer_than_max_age_is_ignored_here(tmp_path) -> None:  # type: ignore[no-untyped-def]
    """Finding K1-F3: why the KMS signer's ``checkpoint_max_window`` must equal this
    service's ``max_age``."""
    import base64

    from cryptography.hazmat.primitives.asymmetric import ed25519
    from panasa_runtime_core.config.activation import SignatureAlgorithm
    from panasa_runtime_core.registry.descriptors import RuntimeEnvironment

    from panasa_decision_authority.activation_trust import ActivationTrust
    from panasa_decision_authority.revocation_readiness import (
        SignedRevocationCheckpoint,
        checkpoint_defects,
    )

    private = ed25519.Ed25519PrivateKey.generate()
    trust = ActivationTrust.from_file(
        _anchor_file(tmp_path, "chk-kms", "ED25519", private.public_key())
    )
    checkpoint = _large_checkpoint().model_copy(
        update={"valid_until": NOW + timedelta(hours=6), "revocation_digests": []}
    )
    signed = SignedRevocationCheckpoint(
        checkpoint=checkpoint,
        algorithm=SignatureAlgorithm.ED25519,
        signature_b64=base64.b64encode(
            private.sign(canonical_checkpoint_payload(checkpoint))
        ).decode(),
    )
    raw = signed.model_dump_json()
    production = RuntimeEnvironment.PRODUCTION
    assert checkpoint_defects(trust, raw, tenant="tenant-a", environment=production) == [
        "invalid_validity_window"
    ]
    assert (
        checkpoint_defects(
            trust, raw, tenant="tenant-a", environment=production, max_age=timedelta(hours=6)
        )
        == []
    )
