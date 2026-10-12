"""Customer KMS ECDSA P-256 activation signing (approval-system side; P4A4-D3, approved).

The private key never leaves customer KMS: ``Sign`` is called with the canonical activation
payload (``MessageType=RAW``, ``ECDSA_SHA_256``) and returns a DER signature, which is the
encoding the runtime's local verifier accepts (``SignatureAlgorithm.ECDSA_P256_SHA256``).

The agent runtime never signs and never calls KMS to verify: it verifies locally against
the customer trust-anchor document. ``export_trust_anchor`` produces an anchor entry for
that document from the KMS public key (``GetPublicKey``), refusing any key that is not an
ECDSA P-256 signing key.

Key rotation: add the new key's anchor (overlap), sign new activations with it, re-sign or
revoke ACTIVE activations of the old key, then move the old key id to
``revoked_key_ids`` (compromise) or drop it (retirement). Keys are selected by the record's
``key_id`` through an explicit ``key_id -> KMS key ARN`` map; a key id outside the map is
refused (never a fallback key).
"""

import base64
import contextlib
import uuid
from collections.abc import Callable, Mapping
from datetime import datetime
from typing import Any, Final

from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    PublicFormat,
    load_der_public_key,
)
from panasa_runtime_core.config import (
    ActivationRecord,
    SignatureAlgorithm,
    SignedActivationRecord,
    activation_digest,
    canonical_activation_payload,
)
from panasa_runtime_core.contracts import (
    AuditEvent,
    AuditEventType,
    AuditResult,
    AuditSink,
    utc_now,
)

from panasa_providers_aws import _sdk

KMS_SIGNING_ALGORITHM: Final = "ECDSA_SHA_256"
KMS_KEY_SPEC: Final = "ECC_NIST_P256"
MAX_RAW_MESSAGE_BYTES: Final = 4096  # KMS limit for MessageType=RAW


class ActivationSigningError(Exception):
    """Signing refused or failed. Reason code only (no key material, no payload)."""

    def __init__(self, reason: str) -> None:
        self.reason = reason
        super().__init__(f"activation signing refused: {reason}")


class KmsActivationSigner:
    def __init__(
        self,
        kms_client: Any,
        key_arns: Mapping[str, str],
        audit: AuditSink,
        *,
        principal_id: str,
        clock: Callable[[], datetime] = utc_now,
    ) -> None:
        if not key_arns:
            raise ActivationSigningError("no_signing_keys")
        self._kms = kms_client
        self._keys = dict(key_arns)
        self._audit = audit
        self._principal = principal_id
        self._clock = clock

    async def sign(self, record: ActivationRecord) -> SignedActivationRecord:
        key_arn = self._keys.get(record.key_id)
        if key_arn is None:
            raise ActivationSigningError("unknown_key_id")
        payload = canonical_activation_payload(record)
        if len(payload) > MAX_RAW_MESSAGE_BYTES:
            raise ActivationSigningError("payload_too_large")
        try:
            response = await _sdk.call(
                self._kms.sign,
                KeyId=key_arn,
                Message=payload,
                MessageType="RAW",
                SigningAlgorithm=KMS_SIGNING_ALGORITHM,
            )
        except Exception as exc:
            raise ActivationSigningError(_sdk.error_code(exc) or "kms_unreachable") from None
        signature = response.get("Signature")
        if not isinstance(signature, bytes | bytearray) or not signature:
            raise ActivationSigningError("invalid_kms_response")
        signed = SignedActivationRecord(
            record=record,
            algorithm=SignatureAlgorithm.ECDSA_P256_SHA256,
            signature_b64=base64.b64encode(bytes(signature)).decode("ascii"),
        )
        with contextlib.suppress(Exception):
            await self._audit.write(
                AuditEvent(
                    event_id=f"activation-signed-{uuid.uuid4().hex}",
                    timestamp=self._clock(),
                    tenant_id=record.tenant_id,
                    agent_id=record.agent_id,
                    event_type=AuditEventType.ACTIVATION_SIGNED,
                    principal_id=self._principal,
                    action="activation.sign",
                    resource=f"activation:{activation_digest(record)}",
                    result=AuditResult.SUCCESS,
                    attributes={
                        "activation_id": activation_digest(record),
                        "version": record.version,
                        "key_id": record.key_id,
                    },
                )
            )
        return signed


async def export_trust_anchor(kms_client: Any, kms_key_id: str, key_id: str) -> dict[str, str]:
    """A trust-anchor entry (public key PEM) for the customer anchor document."""
    try:
        response = await _sdk.call(kms_client.get_public_key, KeyId=kms_key_id)
    except Exception as exc:
        raise ActivationSigningError(_sdk.error_code(exc) or "kms_unreachable") from None
    if (
        response.get("KeySpec", response.get("CustomerMasterKeySpec")) != KMS_KEY_SPEC
        or response.get("KeyUsage") != "SIGN_VERIFY"
        or KMS_SIGNING_ALGORITHM not in (response.get("SigningAlgorithms") or [])
    ):
        raise ActivationSigningError("not_an_ecdsa_p256_signing_key")
    public_key = load_der_public_key(bytes(response["PublicKey"]))
    if not isinstance(public_key, ec.EllipticCurvePublicKey) or not isinstance(
        public_key.curve, ec.SECP256R1
    ):
        raise ActivationSigningError("not_an_ecdsa_p256_signing_key")
    pem = public_key.public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo).decode("ascii")
    return {
        "key_id": key_id,
        "algorithm": SignatureAlgorithm.ECDSA_P256_SHA256.value,
        "public_key_pem": pem,
    }
