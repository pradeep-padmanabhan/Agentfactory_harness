"""Factory authentication by an OIDC/OAuth2 identity provider: AWS Cognito User Pools
(G3 / W7, D16-E). PREPARED for the non-production Factory; tested with locally generated keys
and a local JWKS only (no live Cognito, no network in tests).

What this verifies (server side, on every request):

* the bearer is a JWS compact token signed **RS256** by a key in the pool's JWKS; ``none``,
  HMAC and every other algorithm, an alg/key-type mismatch, an unknown ``kid``, key-injection
  headers (``jku``, ``jwk``, ``x5u``, ``x5c``), ``crit``, duplicate JSON members, a
  non-canonical encoding and an oversize token are refused;
* ``iss`` is exactly ``https://cognito-idp.<region>.amazonaws.com/<user_pool_id>``;
* it is an ACCESS token (``token_use == "access"``) issued to a configured app client
  (``client_id``); ID tokens are refused;
* ``exp``/``iat``/``nbf`` within a small skew, and ``exp - iat`` at most the configured
  maximum lifetime (default 60 min; 15 min recommended for the pool);
* not revoked (``jti``, ``origin_jti``, or the subject signed out after it was issued);
* identity -> authorization mapping: user id = ``sub``; exactly ONE recognised role group in
  ``cognito:groups``; exactly ONE scope group ``tenant:<tenant>:env:<environment>`` whose
  environment equals this deployment's environment;
* re-bound to the CURRENT Factory account (same no-escalation rule as the local auth): the
  account exists, is active, and still has the token's tenant and role.

MFA: Cognito access tokens carry no ``amr``, so MFA can NOT be verified per token. It is a
pool-level precondition (``mfa_configuration = "ON"`` in the pool's Terraform); this adapter
refuses to start unless the deployment asserts it (``require_pool_mfa``). That is a deployment
assertion, not a cryptographic proof.

Federation: issuer, client claim, ``token_use`` requirement and groups claim are all part of
``OidcProfile``, so a customer OIDC IdP can replace Cognito by a profile change (see the G3
design note). JWKS fetching is injectable; nothing here performs network I/O in tests."""

import base64
import binascii
import json
import re
import threading
import urllib.error
import urllib.request
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Final, Protocol

from panasa_factory_api.accounts import Account, Principal
from panasa_factory_api.auth_context import AuthCorrelation
from panasa_factory_api.delegation_policy import RUNTIME_SCOPES
from panasa_factory_api.local_auth import InvalidTokenError, Role

AUTH_METHOD: Final = "cognito"
ALGORITHM: Final = "RS256"
MAX_TOKEN_BYTES: Final = 8192
MAX_JWKS_BYTES: Final = 64 * 1024
MIN_RSA_BITS: Final = 2048
DEFAULT_MAX_LIFETIME: Final = timedelta(minutes=60)
RECOMMENDED_MAX_LIFETIME: Final = timedelta(minutes=15)
DEFAULT_CLOCK_SKEW: Final = timedelta(seconds=30)
DEFAULT_JWKS_TTL: Final = timedelta(hours=1)
# An unknown ``kid`` triggers at most one JWKS refresh per interval (no fetch amplification).
UNKNOWN_KID_REFRESH_INTERVAL: Final = timedelta(seconds=30)
JWKS_FETCH_TIMEOUT_SECONDS: Final = 5.0
_KEY_INJECTION_HEADERS: Final = frozenset({"jku", "jwk", "x5u", "x5c", "crit"})
_MAX_GROUPS: Final = 100

DEFAULT_ROLE_GROUPS: Final[Mapping[str, Role]] = {
    "panasa-admin": Role.ADMIN,
    "panasa-developer": Role.DEVELOPER,
    "panasa-analyst": Role.ANALYST,
    "panasa-auditor": Role.AUDITOR,
}
SCOPE_GROUP_PREFIX: Final = "tenant:"
SCOPE_GROUP: Final = re.compile(
    r"^tenant:(?P<tenant>[A-Za-z0-9][A-Za-z0-9_-]{0,62}):env:(?P<env>[a-z0-9][a-z0-9-]{0,31})$"
)
ENVIRONMENT_SCOPE: Final = re.compile(r"^[a-z0-9][a-z0-9-]{0,31}$")
REGION: Final = re.compile(r"^[a-z]{2}(-[a-z]+)+-\d$")
CLIENT_ID: Final = re.compile(r"^[A-Za-z0-9]{1,128}$")


class TokenRefusedError(InvalidTokenError):
    """A refused bearer token. ``reason`` is a server-side code for diagnostics and tests; the
    HTTP answer stays a bare 401 (no oracle). The token is never included."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


class JwksUnavailableError(Exception):
    """The JWKS could not be fetched or parsed (fail closed)."""


class OidcConfigurationError(ValueError):
    """Refused identity-provider configuration (startup)."""


# --- profile -------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class OidcProfile:
    """Everything provider-specific. ``cognito_profile`` builds the Cognito one; a customer
    OIDC IdP is a different profile (issuer, client claim, token-use rule, groups claim)."""

    issuer: str
    client_ids: frozenset[str]
    environment_scope: str
    client_claim: str = "client_id"
    required_token_use: str | None = "access"  # noqa: S105 - a claim value, not a secret
    groups_claim: str = "cognito:groups"
    role_groups: Mapping[str, Role] = field(default_factory=lambda: dict(DEFAULT_ROLE_GROUPS))
    max_token_lifetime: timedelta = DEFAULT_MAX_LIFETIME
    clock_skew: timedelta = DEFAULT_CLOCK_SKEW
    require_pool_mfa: bool = True
    auth_method: str = AUTH_METHOD

    def __post_init__(self) -> None:
        if not self.issuer.startswith("https://") or self.issuer.endswith("/"):
            raise OidcConfigurationError("oidc_issuer_invalid")
        if not self.client_ids or not all(CLIENT_ID.fullmatch(c) for c in self.client_ids):
            raise OidcConfigurationError("oidc_client_ids_invalid")
        if not ENVIRONMENT_SCOPE.fullmatch(self.environment_scope):
            raise OidcConfigurationError("oidc_environment_scope_invalid")
        roles = list(self.role_groups.values())
        if sorted(roles) != sorted(Role) or any(
            g.startswith(SCOPE_GROUP_PREFIX) or not g for g in self.role_groups
        ):
            raise OidcConfigurationError("oidc_role_groups_invalid")  # each role exactly once
        if not timedelta(minutes=5) <= self.max_token_lifetime <= DEFAULT_MAX_LIFETIME:
            raise OidcConfigurationError("oidc_max_token_lifetime_out_of_range")
        if not timedelta(0) <= self.clock_skew <= timedelta(seconds=120):
            raise OidcConfigurationError("oidc_clock_skew_out_of_range")
        if not self.require_pool_mfa:
            # MFA cannot be verified from a Cognito access token (no ``amr``); the pool must
            # enforce it (``mfa_configuration = "ON"``) and the deployment must assert so.
            raise OidcConfigurationError("oidc_pool_mfa_assertion_required")


def cognito_issuer(region: str, user_pool_id: str) -> str:
    if not REGION.fullmatch(region):
        raise OidcConfigurationError("cognito_region_invalid")
    if not re.fullmatch(re.escape(region) + r"_[A-Za-z0-9]{1,55}", user_pool_id):
        raise OidcConfigurationError("cognito_user_pool_id_invalid")
    return f"https://cognito-idp.{region}.amazonaws.com/{user_pool_id}"


def cognito_profile(
    region: str,
    user_pool_id: str,
    client_ids: frozenset[str],
    environment_scope: str,
    **overrides: Any,
) -> OidcProfile:
    return OidcProfile(
        issuer=cognito_issuer(region, user_pool_id),
        client_ids=client_ids,
        environment_scope=environment_scope,
        **overrides,
    )


# --- JWKS ------------------------------------------------------------------------------

JwksFetcher = Callable[[], bytes]


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *_: Any, **__: Any) -> None:
        raise JwksUnavailableError("jwks_redirect_refused")


def https_fetcher(url: str, timeout: float = JWKS_FETCH_TIMEOUT_SECONDS) -> JwksFetcher:
    """HTTPS GET of the JWKS (no redirects, bounded size). In AWS the URL
    (``cognito-idp.<region>.amazonaws.com``) is reached through the VPC egress allowlist."""
    if not url.startswith("https://"):
        raise OidcConfigurationError("jwks_url_must_be_https")
    opener = urllib.request.build_opener(_NoRedirect)

    def fetch() -> bytes:
        request = urllib.request.Request(url, headers={"Accept": "application/json"})  # noqa: S310
        try:
            with opener.open(request, timeout=timeout) as response:
                if response.status != 200:
                    raise JwksUnavailableError("jwks_http_status")
                data: bytes = response.read(MAX_JWKS_BYTES + 1)
        except JwksUnavailableError:
            raise
        except (urllib.error.URLError, OSError, ValueError):
            raise JwksUnavailableError("jwks_fetch_failed") from None
        return data

    return fetch


def file_fetcher(path: Path) -> JwksFetcher:
    """A local JWKS file (tests, or an air-gapped mirror refreshed by the operator)."""

    def fetch() -> bytes:
        try:
            return path.read_bytes()
        except OSError:
            raise JwksUnavailableError("jwks_file_unreadable") from None

    return fetch


def _parse_jwks(raw: bytes) -> dict[str, Any]:
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.hazmat.primitives.serialization import load_pem_public_key
    from panasa_providers_postgres.security_admin_identity import (
        IdentityAssertionError,
        keys_from_jwks,
    )

    if len(raw) > MAX_JWKS_BYTES:
        raise JwksUnavailableError("jwks_too_large")
    try:
        document = json.loads(raw)
        pems = keys_from_jwks(document)  # refuses private material, small RSA, bad alg, dup kid
    except IdentityAssertionError as error:
        raise JwksUnavailableError(error.reason) from None
    except ValueError:
        raise JwksUnavailableError("jwks_malformed") from None
    keys: dict[str, Any] = {}
    for kid, pem in pems.items():
        key = load_pem_public_key(pem.encode("ascii"))
        if isinstance(key, rsa.RSAPublicKey):
            keys[kid] = key
        # non-RSA keys are ignored: a token naming one is refused as an unknown key
    return keys


class JwksKeySource:
    """TTL-cached signing keys. Rotation: a new ``kid`` is picked up on refresh (on TTL
    expiry, or at most once per ``UNKNOWN_KID_REFRESH_INTERVAL`` when a token names an unknown
    kid); a kid removed from the set is refused after the next refresh. If the set cannot be
    fetched once the cache has expired, every token is refused (fail closed; stale keys are
    never used past their TTL)."""

    def __init__(
        self,
        fetch: JwksFetcher,
        *,
        ttl: timedelta = DEFAULT_JWKS_TTL,
        clock: Callable[[], datetime] = lambda: datetime.now(UTC),
    ) -> None:
        self._fetch = fetch
        self._ttl = ttl
        self._clock = clock
        self._lock = threading.Lock()
        self._keys: dict[str, Any] | None = None
        self._fetched_at: datetime | None = None
        self._last_attempt: datetime | None = None

    def _refresh(self, now: datetime) -> None:
        self._last_attempt = now
        try:
            keys = _parse_jwks(self._fetch())
        except JwksUnavailableError:
            if self._fetched_at is None or now - self._fetched_at >= self._ttl:
                self._keys = None  # expired and unrefreshable: fail closed
            raise
        self._keys = keys
        self._fetched_at = now

    def key(self, kid: str) -> Any:
        now = self._clock()
        with self._lock:
            if (
                self._keys is None
                or self._fetched_at is None
                or now - self._fetched_at >= (self._ttl)
            ):
                if (
                    self._keys is None
                    and self._last_attempt is not None
                    and now - self._last_attempt < UNKNOWN_KID_REFRESH_INTERVAL
                ):
                    raise TokenRefusedError("jwks_unavailable")  # outage backoff, no hammering
                try:
                    self._refresh(now)
                except JwksUnavailableError:
                    raise TokenRefusedError("jwks_unavailable") from None
            if kid not in (self._keys or {}) and (
                self._last_attempt is None
                or now - self._last_attempt >= UNKNOWN_KID_REFRESH_INTERVAL
            ):
                try:
                    self._refresh(now)
                except JwksUnavailableError:
                    if self._keys is None:
                        raise TokenRefusedError("jwks_unavailable") from None
            if self._keys is None or kid not in self._keys:
                raise TokenRefusedError("unknown_key")
            return self._keys[kid]


# --- token verification --------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class VerifiedAccessToken:
    subject: str
    client_id: str
    token_id: str
    origin_token_id: str | None
    groups: tuple[str, ...]
    issued_at: datetime
    expires_at: datetime


def _b64d(part: str) -> bytes:
    if not part or "=" in part:
        raise TokenRefusedError("malformed")
    try:
        raw = base64.urlsafe_b64decode(part + "=" * (-len(part) % 4))
    except (binascii.Error, ValueError):
        raise TokenRefusedError("malformed") from None
    if base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii") != part:
        raise TokenRefusedError("malformed")  # canonical encoding only
    return raw


def _no_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise TokenRefusedError("duplicate_member")
        out[key] = value
    return out


def _json_object(raw: bytes) -> dict[str, Any]:
    try:
        value = json.loads(raw, object_pairs_hook=_no_duplicates)
    except TokenRefusedError:
        raise
    except ValueError:
        raise TokenRefusedError("malformed") from None
    if not isinstance(value, dict):
        raise TokenRefusedError("malformed")
    return value


def _int_time(claims: Mapping[str, Any], name: str) -> int:
    value = claims.get(name)
    if type(value) is not int:  # never bool, float or str
        raise TokenRefusedError(f"claim_{name}_invalid")
    return value


def _short_str(claims: Mapping[str, Any], name: str, limit: int) -> str:
    value = claims.get(name)
    if not isinstance(value, str) or not 0 < len(value) <= limit:
        raise TokenRefusedError(f"claim_{name}_invalid")
    return value


class OidcTokenVerifier:
    def __init__(
        self,
        profile: OidcProfile,
        keys: JwksKeySource,
        clock: Callable[[], datetime] = lambda: datetime.now(UTC),
    ) -> None:
        self._profile = profile
        self._keys = keys
        self._clock = clock

    def verify(self, token: str) -> VerifiedAccessToken:
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import padding, rsa

        p = self._profile
        if not isinstance(token, str) or not token.isascii() or len(token) > MAX_TOKEN_BYTES:
            raise TokenRefusedError("malformed")
        parts = token.split(".")
        if len(parts) != 3:
            raise TokenRefusedError("malformed")
        header = _json_object(_b64d(parts[0]))
        if header.get("alg") != ALGORITHM:
            raise TokenRefusedError("algorithm_not_allowed")
        if _KEY_INJECTION_HEADERS & set(header):
            raise TokenRefusedError("header_not_allowed")
        if header.get("typ", "JWT") != "JWT":
            raise TokenRefusedError("header_typ_invalid")
        kid = header.get("kid")
        if not isinstance(kid, str) or not 0 < len(kid) <= 256:
            raise TokenRefusedError("unknown_key")
        signature = _b64d(parts[2])
        key = self._keys.key(kid)
        if not isinstance(key, rsa.RSAPublicKey) or key.key_size < MIN_RSA_BITS:
            raise TokenRefusedError("key_algorithm_mismatch")
        if len(signature) != (key.key_size + 7) // 8:
            raise TokenRefusedError("bad_signature")
        try:
            key.verify(
                signature,
                f"{parts[0]}.{parts[1]}".encode("ascii"),
                padding.PKCS1v15(),
                hashes.SHA256(),
            )
        except InvalidSignature:
            raise TokenRefusedError("bad_signature") from None

        claims = _json_object(_b64d(parts[1]))
        if claims.get("iss") != p.issuer:
            raise TokenRefusedError("wrong_issuer")
        if p.required_token_use is not None and claims.get("token_use") != p.required_token_use:
            raise TokenRefusedError("wrong_token_use")
        audience = claims.get(p.client_claim)
        audiences = audience if isinstance(audience, list) else [audience]
        matches = [a for a in audiences if isinstance(a, str) and a in p.client_ids]
        if len(matches) != 1:
            raise TokenRefusedError("wrong_client")
        iat = _int_time(claims, "iat")
        exp = _int_time(claims, "exp")
        nbf = _int_time(claims, "nbf") if "nbf" in claims else None
        if not 0 < exp - iat <= int(p.max_token_lifetime.total_seconds()):
            raise TokenRefusedError("lifetime_exceeds_maximum")
        now = self._clock()
        issued = datetime.fromtimestamp(iat, UTC)
        expires = datetime.fromtimestamp(exp, UTC)
        if issued > now + p.clock_skew:
            raise TokenRefusedError("issued_in_the_future")
        if nbf is not None and datetime.fromtimestamp(nbf, UTC) > now + p.clock_skew:
            raise TokenRefusedError("not_yet_valid")
        if now >= expires + p.clock_skew:
            raise TokenRefusedError("expired")
        subject = _short_str(claims, "sub", 128)
        token_id = _short_str(claims, "jti", 256)
        origin = claims.get("origin_jti")
        if origin is not None and (not isinstance(origin, str) or not 0 < len(origin) <= 256):
            raise TokenRefusedError("claim_origin_jti_invalid")
        groups = claims.get(p.groups_claim)
        if (
            not isinstance(groups, list)
            or not groups
            or len(groups) > _MAX_GROUPS
            or not all(isinstance(g, str) and 0 < len(g) <= 128 for g in groups)
        ):
            raise TokenRefusedError("claim_groups_invalid")
        return VerifiedAccessToken(
            subject=subject,
            client_id=matches[0],
            token_id=token_id,
            origin_token_id=origin,
            groups=tuple(groups),
            issued_at=issued,
            expires_at=expires,
        )


# --- identity -> authorization -------------------------------------------------------


@dataclass(frozen=True, slots=True)
class MappedIdentity:
    user_id: str
    tenant_id: str
    role: Role


def map_identity(token: VerifiedAccessToken, profile: OidcProfile) -> MappedIdentity:
    """Group convention (documented in the G3 design note):

    * role: exactly one of the configured role groups (default ``panasa-admin``,
      ``panasa-developer``, ``panasa-analyst``, ``panasa-auditor``); none or several refused;
    * scope: exactly one ``tenant:<tenant>:env:<environment>`` group; a malformed scope group,
      several scope groups, or an environment other than this deployment's are refused.
    Other groups are ignored."""
    roles = {profile.role_groups[g] for g in token.groups if g in profile.role_groups}
    role_groups = [g for g in token.groups if g in profile.role_groups]
    if not roles:
        raise TokenRefusedError("role_missing")
    if len(roles) != 1 or len(role_groups) != 1:
        raise TokenRefusedError("role_ambiguous")
    scopes = [g for g in token.groups if g.startswith(SCOPE_GROUP_PREFIX)]
    if not scopes:
        raise TokenRefusedError("scope_missing")
    if len(scopes) != 1:
        raise TokenRefusedError("scope_ambiguous")
    match = SCOPE_GROUP.fullmatch(scopes[0])
    if match is None:
        raise TokenRefusedError("scope_malformed")
    if match["env"] != profile.environment_scope:
        raise TokenRefusedError("environment_mismatch")
    return MappedIdentity(token.subject, match["tenant"], roles.pop())


# --- accounts and revocation (interfaces + in-memory implementations) -------------------


class DirectoryUnavailableError(RuntimeError):
    """The account directory could not be read. Authentication FAILS CLOSED (D16F-C4): the
    request is refused, never admitted on the token alone."""


class AccountDirectory(Protocol):
    """What the Factory API needs from an account store (local SQLite or IdP-provisioned).
    Every lookup is TENANT-SCOPED (D16F-C4): a persistent directory reads through the tenant's
    own login, so row-level security confines it to that tenant. Backend failures raise
    ``DirectoryUnavailableError``."""

    def get_in_tenant(self, tenant_id: str, user_id: str) -> Account | None: ...

    def in_tenant(self, tenant_id: str) -> list[Account]: ...

    def set_runtime_scopes_in_tenant(
        self, tenant_id: str, user_id: str, scopes: tuple[str, ...]
    ) -> None: ...


class InMemoryAccountDirectory:
    """IdP-provisioned Factory accounts keyed by the IdP ``sub`` (tests / interim). The
    persistent store (PostgreSQL, provisioned from the IdP's user lifecycle) is deferred; the
    LOCAL_MOCK SQLite store is deliberately NOT used in identity-provider mode."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._accounts: dict[str, Account] = {}

    def provision(
        self,
        subject: str,
        tenant_id: str,
        email: str,
        role: Role,
        runtime_scopes: tuple[str, ...] = (),
    ) -> Account:
        if not subject or not tenant_id or not email:
            raise ValueError("subject, tenant and email are required")
        if set(runtime_scopes) - RUNTIME_SCOPES:
            raise ValueError("unknown runtime scope")
        account = Account(
            subject, tenant_id, email.lower(), Role(role), True, tuple(sorted(set(runtime_scopes)))
        )
        with self._lock:
            if subject in self._accounts:
                raise ValueError("account already provisioned")
            self._accounts[subject] = account
        return account

    def _replace(self, user_id: str, **changes: Any) -> None:
        with self._lock:
            current = self._accounts[user_id]
            values = {
                "user_id": current.user_id,
                "tenant_id": current.tenant_id,
                "email": current.email,
                "role": current.role,
                "active": current.active,
                "runtime_scopes": current.runtime_scopes,
                **changes,
            }
            self._accounts[user_id] = Account(**values)

    def get(self, user_id: str) -> Account | None:
        with self._lock:
            return self._accounts.get(user_id)

    def get_in_tenant(self, tenant_id: str, user_id: str) -> Account | None:
        account = self.get(user_id)
        return account if account is not None and account.tenant_id == tenant_id else None

    def in_tenant(self, tenant_id: str) -> list[Account]:
        with self._lock:
            found = [a for a in self._accounts.values() if a.tenant_id == tenant_id]
        return sorted(found, key=lambda a: a.email)

    def set_runtime_scopes_in_tenant(
        self, tenant_id: str, user_id: str, scopes: tuple[str, ...]
    ) -> None:
        if self.get_in_tenant(tenant_id, user_id) is None:
            raise KeyError("account not in tenant")
        self.set_runtime_scopes(user_id, scopes)

    def set_runtime_scopes(self, user_id: str, scopes: tuple[str, ...]) -> None:
        clean = tuple(sorted(set(scopes)))
        if set(clean) - RUNTIME_SCOPES:
            raise ValueError("unknown runtime scope")
        self._replace(user_id, runtime_scopes=clean)

    def set_role(self, user_id: str, role: Role) -> None:
        self._replace(user_id, role=Role(role))

    def deactivate(self, user_id: str) -> None:
        self._replace(user_id, active=False)


class RevocationList(Protocol):
    """``tenant_id`` is the tenant the request is being authenticated into (a persistent list
    is tenant-scoped like the directory). Backend failures raise
    ``DirectoryUnavailableError`` (fail closed)."""

    def is_revoked(self, token: VerifiedAccessToken, tenant_id: str) -> bool: ...


class InMemoryRevocationList:
    """Server-side revocation before expiry. Entries are kept until the revoked token would
    have expired anyway (then purged). Revoke by ``jti`` (one access token), by
    ``origin_jti`` (every access token from one Cognito refresh-token lineage, e.g. after
    ``RevokeToken``) or by subject (global sign-out: tokens issued before a time)."""

    def __init__(self, clock: Callable[[], datetime] = lambda: datetime.now(UTC)) -> None:
        self._clock = clock
        self._lock = threading.Lock()
        self._tokens: dict[str, datetime] = {}
        self._origins: dict[str, datetime] = {}
        self._subjects: dict[str, datetime] = {}

    def revoke_token(self, token_id: str, until: datetime) -> None:
        with self._lock:
            self._tokens[token_id] = until

    def revoke_origin(self, origin_token_id: str, until: datetime) -> None:
        with self._lock:
            self._origins[origin_token_id] = until

    def sign_out_subject(self, subject: str, at: datetime | None = None) -> None:
        with self._lock:
            self._subjects[subject] = at or self._clock()

    def _purge(self) -> None:
        now = self._clock()
        for table in (self._tokens, self._origins):
            for key in [k for k, until in table.items() if until <= now]:
                del table[key]

    def is_revoked(self, token: VerifiedAccessToken, tenant_id: str | None = None) -> bool:
        del tenant_id  # in-memory, single tenant-agnostic table (tests / interim)
        with self._lock:
            self._purge()
            if token.token_id in self._tokens:
                return True
            if token.origin_token_id is not None and token.origin_token_id in self._origins:
                return True
            signed_out = self._subjects.get(token.subject)
            return signed_out is not None and token.issued_at <= signed_out


# --- service -------------------------------------------------------------------------


class OidcAuthService:
    """Request authentication in identity-provider mode. There is no login or refresh here:
    tokens are issued by the identity provider (Cognito hosted UI / OAuth2), never by the
    Factory."""

    def __init__(
        self,
        profile: OidcProfile,
        verifier: OidcTokenVerifier,
        directory: AccountDirectory,
        revocations: RevocationList,
    ) -> None:
        if not profile.require_pool_mfa:  # unreachable (profile refuses), kept explicit
            raise OidcConfigurationError("oidc_pool_mfa_assertion_required")
        self._profile = profile
        self._verifier = verifier
        self._directory = directory
        self._revocations = revocations

    def authenticate(self, access_token: str) -> Principal:
        """The ONLY way a request gets a tenant and a role. Raises ``TokenRefusedError``."""
        token = self._verifier.verify(access_token)
        identity = map_identity(token, self._profile)
        # The token's tenant only selects WHICH tenant's directory is consulted; the directory
        # record (active membership and role) is the authority (D16F-C4). Directory errors
        # propagate as DirectoryUnavailableError: the request is refused, never admitted.
        if self._revocations.is_revoked(token, identity.tenant_id):
            raise TokenRefusedError("revoked")
        account = self._directory.get_in_tenant(identity.tenant_id, identity.user_id)
        if account is None:
            raise TokenRefusedError("account_not_provisioned")
        if not account.active:
            raise TokenRefusedError("account_disabled")
        if account.tenant_id != identity.tenant_id or account.role is not identity.role:
            raise TokenRefusedError("account_binding_mismatch")  # no escalation, no hopping
        return Principal(
            account.user_id,
            account.tenant_id,
            account.email,
            account.role,
            account.runtime_scopes,
            auth=AuthCorrelation(
                auth_method=self._profile.auth_method,
                subject=token.subject,
                token_id=token.token_id,
                origin_token_id=token.origin_token_id,
                client_id=token.client_id,
            ),
        )


__all__ = [
    "DEFAULT_ROLE_GROUPS",
    "AccountDirectory",
    "DirectoryUnavailableError",
    "InMemoryAccountDirectory",
    "InMemoryRevocationList",
    "JwksKeySource",
    "JwksUnavailableError",
    "MappedIdentity",
    "OidcAuthService",
    "OidcConfigurationError",
    "OidcProfile",
    "OidcTokenVerifier",
    "RevocationList",
    "TokenRefusedError",
    "VerifiedAccessToken",
    "cognito_issuer",
    "cognito_profile",
    "file_fetcher",
    "https_fetcher",
    "map_identity",
]
