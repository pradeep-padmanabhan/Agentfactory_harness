"""D-1 test support: a test ISSUER (the Factory's role: an Ed25519 key that signs ``pa1``
assertions; runtimes get only the public key) and a store double for in-process route tests.

The atomic store (nonce + current grant + separation + decision + audit in ONE
transaction) is proven on real PostgreSQL in ``providers-postgres`` and through real
runtime processes in ``test_processes_pg_stores``. In-process route tests run on the SQLite
development store, which has no such store: ``VerifyingHITL`` stands in for it so the
ROUTE's own checks (operator token, signature, issuer, audience, lifetime, bindings,
reviewer match, refusal mapping) can be exercised. It is labelled a double; it never
proves atomicity."""

import json
import secrets
import time
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519
from panasa_providers_local.operator_assertion import TRUST_FILE
from panasa_runtime_core.contracts import ReviewStatus
from panasa_runtime_core.contracts.operator_assertion import (
    HEADER,
    OperatorAction,
    OperatorAssertionClaims,
    VerifiedOperator,
    assemble,
    audience,
    encode_payload,
    signing_input,
)

TENANT = "tenant-local"  # the in-process runtime of tests.conftest.local_env
ISSUER = "panasa-factory:test"


class Issuer:
    def __init__(self, issuer: str = ISSUER) -> None:
        self.issuer = issuer
        self.keys: dict[str, ed25519.Ed25519PrivateKey] = {}
        self.current = self.rotate()

    def rotate(self) -> str:
        kid = f"oa-{secrets.token_hex(4)}"
        self.keys[kid] = ed25519.Ed25519PrivateKey.generate()
        self.current = kid
        return kid

    def publish(self, data_dir: Path, kids: list[str] | None = None) -> None:
        """Write the runtime's trust document (public keys only)."""
        keys = {}
        for kid in kids if kids is not None else list(self.keys):
            public = (
                self.keys[kid]
                .public_key()
                .public_bytes(
                    serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
                )
            )
            keys[kid] = public.decode("ascii")
        (data_dir / TRUST_FILE).write_text(
            json.dumps({"issuer": self.issuer, "keys": keys}), encoding="utf-8"
        )

    def claims(
        self,
        agent_id: str,
        subject: str,
        action: OperatorAction,
        resource: str,
        decision: str,
        **overrides: Any,
    ) -> dict[str, Any]:
        now = int(time.time())
        claims: dict[str, Any] = {
            "kid": self.current,
            "iss": self.issuer,
            "aud": audience(TENANT, agent_id),
            "t": TENANT,
            "a": agent_id,
            "v": 1,
            "sub": subject,
            "act": action.value,
            "res": resource,
            "dec": decision,
            "iat": now,
            "exp": now + 60,
            "n": secrets.token_urlsafe(24),
        }
        claims.update(overrides)
        return {k: v for k, v in claims.items() if v is not None}

    def sign(self, claims: dict[str, Any], key: ed25519.Ed25519PrivateKey | None = None) -> str:
        payload = encode_payload(OperatorAssertionClaims.model_validate(claims))
        signer = key or self.keys[claims["kid"]]
        return assemble(payload, signer.sign(signing_input(payload)))

    def header(self, *args: Any, **overrides: Any) -> dict[str, str]:
        return {HEADER: self.sign(self.claims(*args, **overrides))}


class VerifyingHITL:
    """Store DOUBLE (see the module docstring): attaches ``decide_verified`` to the SQLite
    HITL provider instance (as the fault wrappers patch ``claim_resume``), records the
    verified operator it was given and decides through the provider; ``refusal`` makes it
    raise like the real store would."""

    def __init__(self, inner: Any) -> None:
        self._inner = inner
        self.calls: list[VerifiedOperator] = []
        self.refusal: Exception | None = None
        inner.decide_verified = self.decide_verified
        inner.verifying = self

    async def decide_verified(
        self, review_id: str, status: ReviewStatus, operator: VerifiedOperator, version: int
    ) -> bool:
        self.calls.append(operator)
        if self.refusal is not None:
            raise self.refusal
        decided: bool = await self._inner.decide(review_id, status, decided_by=operator.subject)
        return decided
