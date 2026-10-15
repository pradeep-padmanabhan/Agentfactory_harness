"""draft.11 delegation assertion signing (parent side) and the specialist trust domain.

The orchestrator runtime signs every assertion with its tenant's customer-controlled
delegation key (D11-A5). In production the private key stays in the customer's KMS/HSM and
is never exported; the local Ed25519 key file is a development stand-in
(``panasa_providers_local``). Specialists verify with the customer-anchored
``AsymmetricSignatureVerifier`` (rotation: several anchors; revocation: ``revoked_key_ids``).
"""

from collections.abc import Mapping
from typing import Protocol, runtime_checkable

from panasa_runtime_core.config import SignatureAlgorithm, SignatureVerifier
from panasa_runtime_core.contracts.delegation import (
    DelegationAssertion,
    DelegationClaims,
    TenantKeyTrustDomain,
    canonical_delegation_payload,
    encode_signature,
)
from panasa_runtime_core.registry import RuntimeEnvironment

from agent_harness.errors import HarnessStartupError
from agent_harness.signing import AsymmetricSignatureVerifier


@runtime_checkable
class DelegationSigner(Protocol):
    @property
    def key_id(self) -> str: ...

    @property
    def algorithm(self) -> SignatureAlgorithm: ...

    @property
    def is_production_grade(self) -> bool:
        """False for local/test signers; refused in PRODUCTION."""
        ...

    async def sign(self, payload: bytes) -> bytes:
        """Raw signature (Ed25519: 64 bytes; P-256: DER) over ``payload``."""
        ...


async def sign_assertion(claims: DelegationClaims, signer: DelegationSigner) -> DelegationAssertion:
    signature = await signer.sign(canonical_delegation_payload(claims))
    return DelegationAssertion(
        claims=claims,
        key_id=signer.key_id,
        algorithm=signer.algorithm,
        signature=encode_signature(signature),
    )


def delegation_trust_domain(
    verifier: SignatureVerifier,
    key_tenants: Mapping[str, str],
    environment: RuntimeEnvironment,
) -> TenantKeyTrustDomain:
    """The specialist's trust domain: one customer key per tenant trust domain (D11-A5).
    PRODUCTION requires the customer-anchored asymmetric verifier."""
    if environment is RuntimeEnvironment.PRODUCTION and not isinstance(
        verifier, AsymmetricSignatureVerifier
    ):
        raise HarnessStartupError(["delegation_verifier_not_customer_anchored"])
    if not key_tenants:
        raise HarnessStartupError(["delegation_trust_domain_empty"])
    return TenantKeyTrustDomain(verifier, key_tenants)


__all__ = ["DelegationSigner", "delegation_trust_domain", "sign_assertion"]
