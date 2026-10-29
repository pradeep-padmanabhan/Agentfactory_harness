"""TEST SUPPORT: real ``pa1`` operator assertions for store-level tests.

Since migration 0014 a store records the verified assertion as decision evidence and
refuses an operator without one, and the detective verifier (``decision_evidence``)
re-verifies it with public keys only. One FIXED Ed25519 test key, so every worker process
of the concurrency tests signs and verifies with the same key. Test-only: never a real
key; production signing is the Factory's (``D16C_D1_FOLLOWUP_DESIGNS.md`` §1)."""

import time
from typing import Final

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric import ed25519
from panasa_runtime_core.contracts.operator_assertion import (
    OperatorAction,
    OperatorAssertionClaims,
    assemble,
    audience,
    encode_payload,
    signing_input,
)

ISSUER: Final = "panasa-factory:test"
KID: Final = "oa-test"
_KEY: Final = ed25519.Ed25519PrivateKey.from_private_bytes(bytes(range(32)))
_PUBLIC: Final = _KEY.public_key()


def sign(
    *,
    subject: str,
    action: OperatorAction,
    resource: str,
    decision: str,
    nonce: str,
    tenant: str = "tenant-test",
    agent: str = "agent-a",
    version: int = 1,
    run: str | None = None,
    tool: str | None = None,
    issued_at: int | None = None,
    issuer: str = ISSUER,
    kid: str = KID,
    key: ed25519.Ed25519PrivateKey | None = None,
) -> str:
    iat = int(time.time()) if issued_at is None else issued_at
    claims = OperatorAssertionClaims(
        kid=kid,
        iss=issuer,
        aud=audience(tenant, agent),
        t=tenant,
        a=agent,
        v=version,
        sub=subject,
        act=action,
        res=resource,
        dec=decision,
        run=run,
        tool=tool,
        iat=iat,
        exp=iat + 60,
        n=nonce,
    )
    payload = encode_payload(claims)
    return assemble(payload, (key or _KEY).sign(signing_input(payload)))


def check_signature(kid: str, message: bytes, signature: bytes) -> bool:
    """The verifier's view: public key only, one known key id."""
    if kid != KID:
        return False
    try:
        _PUBLIC.verify(signature, message)
    except InvalidSignature:
        return False
    return True


__all__ = ["ISSUER", "KID", "check_signature", "sign"]
