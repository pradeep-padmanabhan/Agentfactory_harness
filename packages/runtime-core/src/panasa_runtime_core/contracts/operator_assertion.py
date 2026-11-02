"""Verified human operator identity for operator decisions (D16-C D-1, draft.17).

A runtime never takes a human's identity from a request body. Every review decision and
every reconciliation resolution carries a ``pa1`` operator assertion
(``Panasa-Operator-Assertion`` header): short-lived, single-use and signed with Ed25519 by
the deployment's authentication boundary (the Factory) AFTER it authenticated the human
and checked their grant. The runtime holds PUBLIC keys only, so neither the runtime nor a
holder of the operator service token can mint one. The runtime then independently
checks the signature, issuer, audience, lifetime, every binding (tenant, agent, version,
action, resource, decision, run, tool), the reviewer's CURRENT grant, separation of
duties and single use of the nonce; the last three in the same transaction as the
decision and its audit event (store side).

Format (base64url without padding)::

    pa1.<base64url(canonical JSON claims)>.<base64url(Ed25519(key, "pa1." + payload))>

This module is pure (Core depends on pydantic only): the signature check is injected
(``SignatureCheck``), so key material and cryptography stay in the adapters.
"""

import base64
import binascii
import json
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from enum import StrEnum
from typing import Annotated, Final

from pydantic import PositiveInt, StringConstraints, ValidationError

from panasa_runtime_core.contracts.common import AgentId, CoreModel, Identifier, TenantId

PREFIX: Final = "pa1."
HEADER: Final = "Panasa-Operator-Assertion"
MAX_LIFETIME_SECONDS: Final = 60
CLOCK_SKEW_SECONDS: Final = 5
MAX_TOKEN_CHARS: Final = 4096

KeyId = Annotated[str, StringConstraints(pattern=r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$")]
Nonce = Annotated[str, StringConstraints(pattern=r"^[A-Za-z0-9_-]{16,64}$")]
UserId = Annotated[str, StringConstraints(pattern=r"^[A-Za-z0-9][A-Za-z0-9._@:-]{0,127}$")]

SignatureCheck = Callable[[str, bytes, bytes], bool]
"""``(kid, signing_input, signature) -> valid``. Unknown or retired ``kid``: False."""


class OperatorAction(StrEnum):
    HITL_DECIDE = "hitl.decide"
    RECONCILIATION_RESOLVE = "reconciliation.resolve"


class AssertionRefusal(StrEnum):
    """Response detail codes. Nothing is recorded on any refusal."""

    REQUIRED = "identity_assertion_required"  # 401
    INVALID = "identity_assertion_invalid"  # 401
    REPLAYED = "identity_assertion_replayed"  # 401
    BINDING_MISMATCH = "identity_binding_mismatch"  # 403
    REVIEWER_MISMATCH = "reviewer_mismatch"  # 403
    NOT_AUTHORISED = "reviewer_not_authorised"  # 403
    SELF_APPROVAL = "self_approval_refused"  # 403
    TRUST_UNAVAILABLE = "identity_trust_unavailable"  # 503


class OperatorAssertionError(Exception):
    def __init__(self, refusal: AssertionRefusal) -> None:
        super().__init__(refusal.value)
        self.refusal = refusal


class DecisionAuthorityRequiredError(Exception):
    """D16-C D-B: this tenant's operator decisions are recorded by its Decision Authority
    (enforcement state ``authority_enabled`` or later). A runtime records nothing and
    answers ``410 decision_authority_required``; the database refuses independently."""


class OperatorAssertionClaims(CoreModel):
    kid: KeyId
    iss: Identifier
    aud: Identifier
    t: TenantId
    a: AgentId
    v: PositiveInt
    sub: UserId
    act: OperatorAction
    res: Identifier
    dec: Annotated[str, StringConstraints(pattern=r"^[a-z_]{1,32}$")]
    run: Identifier | None = None
    tool: Identifier | None = None
    iat: int
    exp: int
    n: Nonce


@dataclass(frozen=True, slots=True)
class VerifiedOperator:
    """The verified human for ONE operator decision. The store consumes ``nonce`` in the
    decision's transaction; ``request_token`` identifies THIS request's own commit on an
    ambiguous retry (a different request with the same assertion is a replay)."""

    subject: str
    issuer: str
    nonce: str
    action: OperatorAction
    resource: str
    decision: str
    expires_at: datetime
    key_id: str
    request_token: str
    assertion: str | None = None
    """The verified ``pa1`` token itself, recorded with the decision as evidence that can be
    re-verified later (public keys only). Never logged. A store refuses a decision without
    it."""


def audience(tenant_id: str, agent_id: str) -> str:
    return f"runtime:{tenant_id}/{agent_id}"


def _b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _unb64(text: str) -> bytes:
    if not text or any(c not in _B64_ALPHABET for c in text):
        raise ValueError("not base64url")
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


_B64_ALPHABET: Final = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_")


def encode_payload(claims: OperatorAssertionClaims) -> str:
    document = claims.model_dump(mode="json", exclude_none=True)
    return _b64(json.dumps(document, sort_keys=True, separators=(",", ":")).encode())


def signing_input(payload: str) -> bytes:
    return (PREFIX + payload).encode("ascii")


def assemble(payload: str, signature: bytes) -> str:
    return f"{PREFIX}{payload}.{_b64(signature)}"


def verify_assertion(
    token: str | None,
    *,
    check_signature: SignatureCheck,
    issuer: str,
    expected_audience: str,
    now: float,
) -> OperatorAssertionClaims:
    """Signature, issuer, audience and lifetime. Bindings are checked by ``check_binding``;
    grant, separation of duties and single use by the store, in the decision's
    transaction. Raises ``OperatorAssertionError``."""
    if token is None or not token:
        raise OperatorAssertionError(AssertionRefusal.REQUIRED)
    claims = _signed_claims(token, check_signature)
    if (
        claims.iss != issuer
        or claims.aud != expected_audience
        or claims.iat > now + CLOCK_SKEW_SECONDS
        or claims.exp <= now
        or not _lifetime_ok(claims)
    ):
        raise OperatorAssertionError(AssertionRefusal.INVALID)
    return claims


def verify_recorded_assertion(
    token: str,
    *,
    check_signature: SignatureCheck,
    issuer: str,
    expected_audience: str,
    recorded_at: float,
) -> OperatorAssertionClaims:
    """AFTER THE FACT (the detective control): the same signature, issuer and audience
    checks, and the assertion was live when the decision was recorded (database time,
    within the clock skew), rather than now. Raises ``OperatorAssertionError``."""
    claims = _signed_claims(token, check_signature)
    if (
        claims.iss != issuer
        or claims.aud != expected_audience
        or not _lifetime_ok(claims)
        or not claims.iat - CLOCK_SKEW_SECONDS <= recorded_at <= claims.exp + CLOCK_SKEW_SECONDS
    ):
        raise OperatorAssertionError(AssertionRefusal.INVALID)
    return claims


def _lifetime_ok(claims: OperatorAssertionClaims) -> bool:
    return claims.iat < claims.exp <= claims.iat + MAX_LIFETIME_SECONDS


def _signed_claims(token: str, check_signature: SignatureCheck) -> OperatorAssertionClaims:
    """Format, signature and canonical encoding; nothing time- or audience-dependent."""
    invalid = OperatorAssertionError(AssertionRefusal.INVALID)
    if len(token) > MAX_TOKEN_CHARS or not token.startswith(PREFIX):
        raise invalid
    parts = token[len(PREFIX) :].split(".")
    if len(parts) != 2:
        raise invalid
    payload, signature_text = parts
    try:
        raw = json.loads(_unb64(payload))
        signature = _unb64(signature_text)
        kid = raw["kid"] if isinstance(raw, dict) else None
    except (ValueError, KeyError, binascii.Error, UnicodeDecodeError):
        raise invalid from None
    if not isinstance(kid, str) or not check_signature(kid, signing_input(payload), signature):
        raise invalid
    try:
        claims = OperatorAssertionClaims.model_validate(raw)
    except ValidationError:
        raise invalid from None
    if encode_payload(claims) != payload:
        raise invalid  # only the canonical encoding is accepted
    return claims


def check_binding(
    claims: OperatorAssertionClaims,
    *,
    tenant_id: str,
    agent_id: str,
    version: int,
    action: OperatorAction,
    resource: str,
    decision: str,
    run_id: str | None = None,
    tool_name: str | None = None,
) -> None:
    """Everything the human was authorised for must be exactly this request."""
    if (
        claims.t != tenant_id
        or claims.a != agent_id
        or claims.v != version
        or claims.act is not action
        or claims.res != resource
        or claims.dec != decision
        or claims.run != run_id
        or claims.tool != tool_name
    ):
        raise OperatorAssertionError(AssertionRefusal.BINDING_MISMATCH)


def verified_operator(
    claims: OperatorAssertionClaims, request_token: str, assertion: str | None = None
) -> VerifiedOperator:
    return VerifiedOperator(
        subject=claims.sub,
        issuer=claims.iss,
        nonce=claims.n,
        action=claims.act,
        resource=claims.res,
        decision=claims.dec,
        expires_at=datetime.fromtimestamp(claims.exp, UTC),
        key_id=claims.kid,
        request_token=request_token,
        assertion=assertion,
    )


__all__ = [
    "CLOCK_SKEW_SECONDS",
    "HEADER",
    "MAX_LIFETIME_SECONDS",
    "PREFIX",
    "AssertionRefusal",
    "DecisionAuthorityRequiredError",
    "OperatorAction",
    "OperatorAssertionClaims",
    "OperatorAssertionError",
    "SignatureCheck",
    "VerifiedOperator",
    "assemble",
    "audience",
    "check_binding",
    "encode_payload",
    "signing_input",
    "verified_operator",
    "verify_assertion",
    "verify_recorded_assertion",
]
