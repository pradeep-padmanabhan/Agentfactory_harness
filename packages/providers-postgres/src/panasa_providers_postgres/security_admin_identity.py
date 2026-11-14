"""K2E2-F4a (D16-C, 2026-11-13): the CUSTOMER identity-provider integration contract for
registering an individual security administrator (gated migration 0025). PREPARED, NOT WIRED to
any live IdP; tested with locally generated keys only.

Contract (customer-owned; values come from customer configuration, never defaults):

* The customer IdP issues a SIGNED assertion (JWS compact, OIDC ID-token shape) for the person
  being registered, produced by an interactive sign-in that the IdP itself subjected to MFA.
  Accepted algorithms: ES256 and RS256; ``none``, HMAC and unknown ``kid`` are refused; ``crit``
  headers are refused.
* Required claims: ``iss`` (exact), ``aud`` (contains the configured audience), ``exp``,
  ``iat``, ``jti`` (the assertion id), ``sub``, ``auth_time`` (fresh: default at most 10
  minutes, the database allows 15), ``amr`` (at least one configured MFA value, mapped to the
  database's MFA method), the configured PERSON claim (an HR/employee id, not an e-mail alias),
  the configured SCOPE claim (``"<tenant>/<environment>"`` values) and, when configured, an
  ``acr`` value and an account-type claim equal to ``individual``.
* Shared or ambiguous identities are refused: a non-individual account type, a person or
  subject on the customer's shared-account deny list, a missing person claim, more than one
  person value; the database additionally refuses one IdP subject for two logins or people.
* Requester and approver are different people: enforced by the database on the person id
  recorded here (and on the IdP subject).
* Tenant/environment binding: provisioning may register a scope only if the assertion's scope
  claim contains it.
* Audit correlation: the database records the assertion id, its sha256, the subject and the
  authentication time (``trust_identity_assertions``, single use); the customer correlates the
  assertion id (and ``sid`` when present) with the IdP sign-in log, and history rows' server
  process ids with the PostgreSQL connection log.

There is deliberately NO way to pass an MFA method or authentication time by hand:
``PgSecurityAdminProvisioner.register`` takes only a ``VerifiedAdminIdentity``, which only
``verify_admin_assertion`` creates. The database cannot verify the signature itself; production
evidence is the retained assertion plus the IdP log (acceptance package 5/F4)."""

import base64
import hashlib
import json
import re
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any, Final

from panasa_providers_postgres.connection import connect
from panasa_providers_postgres.settings import DatabaseSettings

ALGORITHMS: Final = frozenset({"ES256", "RS256"})
DB_MFA_METHODS: Final = frozenset({"webauthn", "totp", "smartcard", "push"})
DEFAULT_MAX_AUTH_AGE: Final = timedelta(minutes=10)
DB_MAX_AUTH_AGE: Final = timedelta(minutes=15)
CLOCK_SKEW: Final = timedelta(seconds=60)
MAX_TOKEN_BYTES: Final = 16_384
SCOPE: Final = re.compile(r"^(?P<tenant>[^/\s]{1,128})/(?P<env>production|development|test)$")
PERSON: Final = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._@-]{2,127}$")


class IdentityAssertionError(Exception):
    """A reason code; the assertion and its claims are never included."""

    def __init__(self, reason: str) -> None:
        super().__init__(f"identity assertion refused: {reason}")
        self.reason = reason


@dataclass(frozen=True, slots=True)
class IdentityContract:
    issuer: str
    audience: str
    keys: Mapping[str, str]  # kid -> PEM public key (customer IdP signing keys)
    amr_to_mfa_method: Mapping[str, str]  # e.g. {"hwk": "webauthn", "otp": "totp"}
    person_claim: str = "employee_id"
    scope_claim: str = "panasa_secadmin_scopes"
    account_type_claim: str | None = "account_type"
    required_acr: frozenset[str] = field(default_factory=frozenset)
    shared_deny_list: frozenset[str] = field(default_factory=frozenset)  # persons or subjects
    max_auth_age: timedelta = DEFAULT_MAX_AUTH_AGE

    def __post_init__(self) -> None:
        if not self.issuer.startswith("https://") or not self.audience or not self.keys:
            raise IdentityAssertionError("contract_incomplete")
        if not self.amr_to_mfa_method or not set(self.amr_to_mfa_method.values()) <= set(
            DB_MFA_METHODS
        ):
            raise IdentityAssertionError("contract_mfa_mapping_invalid")
        if self.max_auth_age > DB_MAX_AUTH_AGE:
            raise IdentityAssertionError("contract_auth_age_above_database_limit")


@dataclass(frozen=True, slots=True)
class VerifiedAdminIdentity:
    """Created only by ``verify_admin_assertion``."""

    issuer: str
    subject: str
    person_id: str
    mfa_method: str
    auth_time: datetime
    scopes: frozenset[tuple[str, str]]
    assertion_id: str
    assertion_sha256: str
    session_id: str | None


def _b64url(part: str) -> bytes:
    try:
        return base64.urlsafe_b64decode(part + "=" * (-len(part) % 4))
    except Exception:
        raise IdentityAssertionError("malformed") from None


def _verify_signature(alg: str, pem: str, signing_input: bytes, signature: bytes) -> None:
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa, utils
    from cryptography.hazmat.primitives.serialization import load_pem_public_key

    try:
        key = load_pem_public_key(pem.encode("ascii"))
    except Exception:
        raise IdentityAssertionError("contract_key_invalid") from None
    try:
        if alg == "ES256":
            if not isinstance(key, ec.EllipticCurvePublicKey) or key.curve.name != "secp256r1":
                raise IdentityAssertionError("key_algorithm_mismatch")
            if len(signature) != 64:
                raise IdentityAssertionError("bad_signature")
            der = utils.encode_dss_signature(
                int.from_bytes(signature[:32], "big"), int.from_bytes(signature[32:], "big")
            )
            key.verify(der, signing_input, ec.ECDSA(hashes.SHA256()))
        else:
            if not isinstance(key, rsa.RSAPublicKey) or key.key_size < 2048:
                raise IdentityAssertionError("key_algorithm_mismatch")
            key.verify(signature, signing_input, padding.PKCS1v15(), hashes.SHA256())
    except InvalidSignature:
        raise IdentityAssertionError("bad_signature") from None


def _time(claims: Mapping[str, Any], name: str) -> datetime:
    value = claims.get(name)
    if not isinstance(value, int | float) or isinstance(value, bool):
        raise IdentityAssertionError(f"claim_{name}_missing")
    return datetime.fromtimestamp(value, UTC)


def verify_admin_assertion(
    token: str,
    contract: IdentityContract,
    *,
    now: Callable[[], datetime] | None = None,
) -> VerifiedAdminIdentity:
    """Verify the customer IdP's signed assertion against ``contract``; refuse otherwise."""
    current = (now or (lambda: datetime.now(UTC)))()
    if not isinstance(token, str) or len(token.encode("utf-8")) > MAX_TOKEN_BYTES:
        raise IdentityAssertionError("malformed")
    parts = token.split(".")
    if len(parts) != 3:
        raise IdentityAssertionError("malformed")
    try:
        header = json.loads(_b64url(parts[0]))
        claims = json.loads(_b64url(parts[1]))
    except IdentityAssertionError:
        raise
    except Exception:
        raise IdentityAssertionError("malformed") from None
    if not isinstance(header, dict) or not isinstance(claims, dict):
        raise IdentityAssertionError("malformed")
    alg = header.get("alg")
    if alg not in ALGORITHMS:
        raise IdentityAssertionError("algorithm_not_allowed")
    if "crit" in header:
        raise IdentityAssertionError("critical_header_not_supported")
    kid = header.get("kid")
    if not isinstance(kid, str) or kid not in contract.keys:
        raise IdentityAssertionError("unknown_key")
    _verify_signature(
        str(alg), contract.keys[kid], f"{parts[0]}.{parts[1]}".encode("ascii"), _b64url(parts[2])
    )

    if claims.get("iss") != contract.issuer:
        raise IdentityAssertionError("wrong_issuer")
    audience = claims.get("aud")
    audiences = audience if isinstance(audience, list) else [audience]
    if contract.audience not in audiences:
        raise IdentityAssertionError("wrong_audience")
    if _time(claims, "exp") <= current - CLOCK_SKEW:
        raise IdentityAssertionError("expired")
    if _time(claims, "iat") > current + CLOCK_SKEW:
        raise IdentityAssertionError("issued_in_the_future")
    if "nbf" in claims and _time(claims, "nbf") > current + CLOCK_SKEW:
        raise IdentityAssertionError("not_yet_valid")
    auth_time = _time(claims, "auth_time")
    if auth_time > current + CLOCK_SKEW or current - auth_time > contract.max_auth_age:
        raise IdentityAssertionError("authentication_not_fresh")
    jti = claims.get("jti")
    if not isinstance(jti, str) or not 8 <= len(jti) <= 256:
        raise IdentityAssertionError("claim_jti_missing")
    subject = claims.get("sub")
    if not isinstance(subject, str) or not 1 <= len(subject) <= 256:
        raise IdentityAssertionError("claim_sub_missing")

    amr = claims.get("amr")
    if not isinstance(amr, list):
        raise IdentityAssertionError("mfa_not_asserted")
    methods = [contract.amr_to_mfa_method[a] for a in amr if a in contract.amr_to_mfa_method]
    if not methods:
        raise IdentityAssertionError("mfa_not_asserted")
    if contract.required_acr and claims.get("acr") not in contract.required_acr:
        raise IdentityAssertionError("acr_insufficient")

    if contract.account_type_claim is not None and (
        claims.get(contract.account_type_claim) != "individual"
    ):
        raise IdentityAssertionError("not_an_individual_account")
    person = claims.get(contract.person_claim)
    if isinstance(person, list):
        raise IdentityAssertionError("ambiguous_person")
    if not isinstance(person, str) or not PERSON.fullmatch(person):
        raise IdentityAssertionError("claim_person_missing")
    if person in contract.shared_deny_list or subject in contract.shared_deny_list:
        raise IdentityAssertionError("shared_identity")

    raw_scopes = claims.get(contract.scope_claim)
    if not isinstance(raw_scopes, list) or not raw_scopes:
        raise IdentityAssertionError("claim_scope_missing")
    scopes: set[tuple[str, str]] = set()
    for value in raw_scopes:
        match = SCOPE.fullmatch(value) if isinstance(value, str) else None
        if match is None:
            raise IdentityAssertionError("claim_scope_invalid")
        scopes.add((match["tenant"], match["env"]))
    sid = claims.get("sid")
    return VerifiedAdminIdentity(
        issuer=contract.issuer,
        subject=subject,
        person_id=person,
        mfa_method=methods[0],
        auth_time=auth_time,
        scopes=frozenset(scopes),
        assertion_id=jti,
        assertion_sha256=hashlib.sha256(token.encode("utf-8")).hexdigest(),
        session_id=sid if isinstance(sid, str) else None,
    )


class PgSecurityAdminProvisioner:
    """Customer identity provisioning's login (``panasa_provisioner``). Registers a login for a
    VERIFIED identity, for a scope the assertion grants. No manual MFA or person input."""

    def __init__(self, settings: DatabaseSettings) -> None:
        self._settings = settings

    async def register(
        self, login: str, identity: VerifiedAdminIdentity, tenant: str, environment: str
    ) -> None:
        if not isinstance(identity, VerifiedAdminIdentity):
            raise IdentityAssertionError("unverified_identity")
        if (tenant, environment) not in identity.scopes:
            raise IdentityAssertionError("scope_not_granted_by_identity_provider")
        connection = await connect(self._settings, application_name="panasa-identity-provisioning")
        try:
            await connection.execute(
                "SELECT panasa.register_security_administrator($1, $2, $3, $4, $5, $6, $7, $8, "
                "$9, $10)",
                login,
                identity.person_id,
                identity.issuer,
                identity.subject,
                identity.mfa_method,
                identity.auth_time,
                tenant,
                environment,
                identity.assertion_id,
                identity.assertion_sha256,
            )
        finally:
            await connection.close()


__all__ = [
    "IdentityAssertionError",
    "IdentityContract",
    "PgSecurityAdminProvisioner",
    "VerifiedAdminIdentity",
    "verify_admin_assertion",
]
