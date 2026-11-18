"""G3 (D16-E): Factory authentication by AWS Cognito User Pool access tokens.

Locally generated RSA keys and a local JWKS only: no Cognito, no network (the conftest guard
fails any non-loopback connection), no key material on disk beyond the test's tmp dir."""

import asyncio
import base64
import json
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa

from panasa_factory_api.accounts import Principal
from panasa_factory_api.app import IdentityComponents, build_services, create_app
from panasa_factory_api.auth_context import AuthCorrelation, bind_auth, current_auth
from panasa_factory_api.local_auth import LocalAuthRefusedError, Role
from panasa_factory_api.oidc_auth import (
    UNKNOWN_KID_REFRESH_INTERVAL,
    InMemoryAccountDirectory,
    InMemoryRevocationList,
    JwksKeySource,
    JwksUnavailableError,
    OidcAuthService,
    OidcConfigurationError,
    OidcTokenVerifier,
    TokenRefusedError,
    cognito_profile,
    file_fetcher,
    https_fetcher,
)
from panasa_factory_api.operator_assertion import FileKeyRing
from panasa_factory_api.settings import SettingsError, load_settings
from tests.asgi import call
from tests.conftest import DATABASES_BY_ROOT, LIVE, factory_env, wizard_body
from tests.pg import FactoryDatabase

REGION = "eu-west-2"
POOL = "eu-west-2_TestPool01"
ISSUER = f"https://cognito-idp.{REGION}.amazonaws.com/{POOL}"
CLIENT = "factoryclient0000000000001"
OTHER_CLIENT = "otherclient000000000000002"
ENVIRONMENT = "nonprod"
T0 = datetime(2026, 11, 17, 12, 0, 0, tzinfo=UTC)


# --- key material and token minting (test-time only) -----------------------------------


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _int_b64(value: int) -> str:
    return _b64(value.to_bytes((value.bit_length() + 7) // 8, "big"))


class Keys:
    def __init__(self) -> None:
        self.private: dict[str, rsa.RSAPrivateKey] = {}

    def add(self, kid: str, bits: int = 2048) -> rsa.RSAPrivateKey:
        key = rsa.generate_private_key(public_exponent=65537, key_size=bits)
        self.private[kid] = key
        return key

    def jwks(self, kids: list[str] | None = None) -> dict[str, Any]:
        out = []
        for kid in kids if kids is not None else list(self.private):
            numbers = self.private[kid].public_key().public_numbers()
            out.append(
                {
                    "kid": kid,
                    "kty": "RSA",
                    "alg": "RS256",
                    "use": "sig",
                    "n": _int_b64(numbers.n),
                    "e": _int_b64(numbers.e),
                }
            )
        return {"keys": out}


KEYS = Keys()
KEYS.add("kid-1")
KEYS.add("kid-2")


def claims(**overrides: Any) -> dict[str, Any]:
    now = int(T0.timestamp())
    base: dict[str, Any] = {
        "sub": "11111111-aaaa-bbbb-cccc-000000000001",
        "iss": ISSUER,
        "client_id": CLIENT,
        "origin_jti": "origin-0001",
        "event_id": "evt-1",
        "token_use": "access",
        "scope": "aws.cognito.signin.user.admin",
        "auth_time": now - 60,
        "iat": now - 60,
        "exp": now - 60 + 15 * 60,
        "jti": "jti-0001",
        "username": "synthetic-user",
        "cognito:groups": ["panasa-developer", f"tenant:tenant-a:env:{ENVIRONMENT}"],
    }
    base.update(overrides)
    return {k: v for k, v in base.items() if v is not ...}


def sign(
    payload: dict[str, Any],
    *,
    kid: str = "kid-1",
    header: dict[str, Any] | None = None,
    key: rsa.RSAPrivateKey | None = None,
) -> str:
    head = {"kid": kid, "alg": "RS256", **(header or {})}
    head = {k: v for k, v in head.items() if v is not ...}
    h = _b64(json.dumps(head).encode())
    p = _b64(json.dumps(payload).encode())
    signer = key or KEYS.private[kid]
    signature = signer.sign(f"{h}.{p}".encode(), padding.PKCS1v15(), hashes.SHA256())
    return f"{h}.{p}.{_b64(signature)}"


# --- service under test --------------------------------------------------------------


class Clock:
    def __init__(self, now: datetime = T0) -> None:
        self.now = now

    def __call__(self) -> datetime:
        return self.now


class Fetcher:
    def __init__(self, document: dict[str, Any] | bytes) -> None:
        self.document = document
        self.calls = 0
        self.fail = False

    def __call__(self) -> bytes:
        self.calls += 1
        if self.fail:
            raise JwksUnavailableError("jwks_fetch_failed")
        if isinstance(self.document, bytes):
            return self.document
        return json.dumps(self.document).encode()


def profile(**overrides: Any) -> Any:
    return cognito_profile(REGION, POOL, frozenset({CLIENT}), ENVIRONMENT, **overrides)


class Rig:
    def __init__(self, fetch: Callable[[], bytes] | None = None, **profile_overrides: Any):
        self.clock = Clock()
        self.fetch = fetch or Fetcher(KEYS.jwks())
        self.keys = JwksKeySource(self.fetch, ttl=timedelta(hours=1), clock=self.clock)
        self.profile = profile(**profile_overrides)
        self.directory = InMemoryAccountDirectory()
        self.revocations = InMemoryRevocationList(self.clock)
        self.directory.provision(claims()["sub"], "tenant-a", "dev@tenant-a.test", Role.DEVELOPER)
        self.service = OidcAuthService(
            self.profile,
            OidcTokenVerifier(self.profile, self.keys, self.clock),
            self.directory,
            self.revocations,
        )

    def refused(self, token: str) -> str:
        with pytest.raises(TokenRefusedError) as caught:
            self.service.authenticate(token)
        return caught.value.reason


def test_a_valid_cognito_access_token_is_accepted_and_bound_to_the_account() -> None:
    rig = Rig()
    who = rig.service.authenticate(sign(claims()))
    assert isinstance(who, Principal)
    assert (who.user_id, who.tenant_id, who.role) == (claims()["sub"], "tenant-a", Role.DEVELOPER)
    assert who.email == "dev@tenant-a.test"
    assert who.auth == AuthCorrelation(
        "cognito", claims()["sub"], "jti-0001", "origin-0001", CLIENT
    )


def test_the_issuer_is_derived_exactly_from_region_and_pool() -> None:
    assert profile().issuer == ISSUER
    with pytest.raises(OidcConfigurationError):
        cognito_profile(REGION, "us-east-1_Other", frozenset({CLIENT}), ENVIRONMENT)
    with pytest.raises(OidcConfigurationError):
        cognito_profile("not a region", POOL, frozenset({CLIENT}), ENVIRONMENT)


# --- algorithm, header and encoding refusals ------------------------------------------


def _unsigned(header: dict[str, Any], payload: dict[str, Any], signature: bytes = b"") -> str:
    return ".".join(
        (_b64(json.dumps(header).encode()), _b64(json.dumps(payload).encode()), _b64(signature))
    )


@pytest.mark.parametrize("alg", ["none", "HS256", "HS512", "RS384", "RS512", "PS256", "ES256"])
def test_every_algorithm_but_rs256_is_refused(alg: str) -> None:
    rig = Rig()
    token = _unsigned({"kid": "kid-1", "alg": alg}, claims(), b"x" * 256)
    assert rig.refused(token) == "algorithm_not_allowed"


def test_an_hmac_token_keyed_with_the_public_key_is_refused() -> None:
    import hashlib
    import hmac

    rig = Rig()
    public_pem = (
        KEYS.private["kid-1"]
        .public_key()
        .public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    )
    head = _b64(json.dumps({"kid": "kid-1", "alg": "HS256"}).encode())
    body = _b64(json.dumps(claims()).encode())
    mac = hmac.new(public_pem, f"{head}.{body}".encode(), hashlib.sha256).digest()
    assert rig.refused(f"{head}.{body}.{_b64(mac)}") == "algorithm_not_allowed"


def test_an_rs256_header_naming_a_non_rsa_key_is_refused() -> None:
    ec_key = ec.generate_private_key(ec.SECP256R1()).public_key().public_numbers()
    jwks = KEYS.jwks()
    jwks["keys"].append(
        {
            "kid": "ec-1",
            "kty": "EC",
            "crv": "P-256",
            "alg": "ES256",
            "x": _b64(ec_key.x.to_bytes(32, "big")),
            "y": _b64(ec_key.y.to_bytes(32, "big")),
        }
    )
    rig = Rig(Fetcher(jwks))
    token = _unsigned({"kid": "ec-1", "alg": "RS256"}, claims(), b"x" * 256)
    assert rig.refused(token) == "unknown_key"  # RS256-only key set: an EC key never verifies


@pytest.mark.parametrize(
    ("header", "reason"),
    [
        ({"kid": "kid-404"}, "unknown_key"),
        ({"kid": ...}, "unknown_key"),
        ({"jku": "https://attacker.example/jwks"}, "header_not_allowed"),
        ({"jwk": {"kty": "RSA"}}, "header_not_allowed"),
        ({"x5u": "https://attacker.example/c"}, "header_not_allowed"),
        ({"x5c": ["MIIB"]}, "header_not_allowed"),
        ({"crit": ["exp"]}, "header_not_allowed"),
        ({"typ": "at+jwt"}, "header_typ_invalid"),
    ],
)
def test_header_refusals(header: dict[str, Any], reason: str) -> None:
    assert Rig().refused(sign(claims(), kid="kid-1", header=header)) == reason


def test_malformed_and_oversize_tokens_are_refused() -> None:
    rig = Rig()
    good = sign(claims())
    head, body, sig = good.split(".")
    for token in (
        "",
        "a.b",
        f"{head}.{body}",
        f"{head}.{body}.{sig}.extra",
        f"{head}=.{body}.{sig}",  # padding is not canonical
        f"{head}.{body}.{sig[:-2]}!!",
        f"{_b64(b'[]')}.{body}.{sig}",
        "x" * 9000,
        sign(claims(padding="p" * 9000)),
    ):
        assert rig.refused(token) in ("malformed", "algorithm_not_allowed")


def test_duplicate_json_members_are_refused() -> None:
    rig = Rig()
    head = _b64(b'{"kid":"kid-1","alg":"RS256","alg":"none"}')
    body = _b64(json.dumps(claims()).encode())
    assert rig.refused(f"{head}.{body}.{_b64(b'x' * 256)}") == "duplicate_member"


def test_a_tampered_payload_fails_the_signature() -> None:
    rig = Rig()
    head, _, sig = sign(claims()).split(".")
    forged = _b64(json.dumps(claims(**{"cognito:groups": ["panasa-admin"]})).encode())
    assert rig.refused(f"{head}.{forged}.{sig}") == "bad_signature"


def test_a_token_signed_by_a_key_outside_the_set_is_refused() -> None:
    rig = Rig()
    stranger = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    assert rig.refused(sign(claims(), key=stranger)) == "bad_signature"


# --- claim refusals --------------------------------------------------------------------

NOW = int(T0.timestamp())


@pytest.mark.parametrize(
    ("overrides", "reason"),
    [
        ({"iss": "https://cognito-idp.eu-west-2.amazonaws.com/eu-west-2_Other"}, "wrong_issuer"),
        ({"iss": ISSUER + "/"}, "wrong_issuer"),
        ({"token_use": "id"}, "wrong_token_use"),
        ({"token_use": ...}, "wrong_token_use"),
        ({"client_id": OTHER_CLIENT}, "wrong_client"),
        ({"client_id": ...}, "wrong_client"),
        ({"exp": NOW - 31, "iat": NOW - 600}, "expired"),
        ({"iat": NOW + 120, "exp": NOW + 600}, "issued_in_the_future"),
        ({"nbf": NOW + 120}, "not_yet_valid"),
        ({"iat": NOW - 60, "exp": NOW - 60 + 3601}, "lifetime_exceeds_maximum"),
        ({"iat": NOW, "exp": NOW}, "lifetime_exceeds_maximum"),
        ({"exp": float(NOW + 600)}, "claim_exp_invalid"),
        ({"iat": True}, "claim_iat_invalid"),
        ({"exp": ...}, "claim_exp_invalid"),
        ({"sub": ...}, "claim_sub_invalid"),
        ({"jti": ...}, "claim_jti_invalid"),
        ({"origin_jti": 7}, "claim_origin_jti_invalid"),
        ({"cognito:groups": ...}, "claim_groups_invalid"),
        ({"cognito:groups": []}, "claim_groups_invalid"),
        ({"cognito:groups": "panasa-admin"}, "claim_groups_invalid"),
    ],
)
def test_claim_refusals(overrides: dict[str, Any], reason: str) -> None:
    assert Rig().refused(sign(claims(**overrides))) == reason


def test_the_configured_maximum_lifetime_can_be_tightened_to_fifteen_minutes() -> None:
    rig = Rig(max_token_lifetime=timedelta(minutes=15))
    assert rig.service.authenticate(sign(claims()))  # exactly 15 minutes
    long_lived = claims(iat=NOW - 60, exp=NOW - 60 + 16 * 60)
    assert rig.refused(sign(long_lived)) == "lifetime_exceeds_maximum"


def test_skew_tolerates_a_slightly_expired_token_but_no_more() -> None:
    rig = Rig()
    assert rig.service.authenticate(sign(claims(iat=NOW - 600, exp=NOW - 10)))
    assert rig.refused(sign(claims(iat=NOW - 600, exp=NOW - 30))) == "expired"


# --- identity -> authorization mapping -------------------------------------------------

SCOPE_A = f"tenant:tenant-a:env:{ENVIRONMENT}"


@pytest.mark.parametrize(
    ("groups", "reason"),
    [
        ([SCOPE_A], "role_missing"),
        (["admins", SCOPE_A], "role_missing"),
        (["panasa-developer", "panasa-admin", SCOPE_A], "role_ambiguous"),
        (["panasa-developer", "panasa-developer", SCOPE_A], "role_ambiguous"),
        (["panasa-developer"], "scope_missing"),
        (["panasa-developer", SCOPE_A, "tenant:tenant-b:env:nonprod"], "scope_ambiguous"),
        (["panasa-developer", SCOPE_A, "tenant:tenant-a:env:production"], "scope_ambiguous"),
        (["panasa-developer", "tenant:tenant-a"], "scope_malformed"),
        (["panasa-developer", "tenant:../x:env:nonprod"], "scope_malformed"),
        (["panasa-developer", "tenant:tenant-a:env:production"], "environment_mismatch"),
    ],
)
def test_group_mapping_refusals(groups: list[str], reason: str) -> None:
    assert Rig().refused(sign(claims(**{"cognito:groups": groups}))) == reason


def test_unrelated_groups_are_ignored() -> None:
    groups = ["us-east-1_Pool_Google", "panasa-developer", SCOPE_A, "marketing"]
    assert Rig().service.authenticate(sign(claims(**{"cognito:groups": groups})))


def test_the_account_binding_refuses_escalation_hopping_and_unprovisioned_subjects() -> None:
    rig = Rig()
    admin = sign(claims(**{"cognito:groups": ["panasa-admin", SCOPE_A]}))
    assert rig.refused(admin) == "account_binding_mismatch"  # IdP group says admin, account not
    hop = sign(claims(**{"cognito:groups": ["panasa-developer", "tenant:tenant-b:env:nonprod"]}))
    # D16F-C4: lookups are tenant-scoped, so tenant B's directory has no such account at all
    # (tenant A's record is never even read): still refused, with the narrower reason.
    assert rig.refused(hop) == "account_not_provisioned"
    stranger = sign(claims(sub="22222222-aaaa-bbbb-cccc-000000000002"))
    assert rig.refused(stranger) == "account_not_provisioned"
    rig.directory.set_role(claims()["sub"], Role.ADMIN)
    assert rig.service.authenticate(admin).role is Role.ADMIN  # current record decides
    assert rig.refused(sign(claims())) == "account_binding_mismatch"


# --- revocation ------------------------------------------------------------------------


def test_a_disabled_account_is_refused_before_the_token_expires() -> None:
    rig = Rig()
    token = sign(claims())
    assert rig.service.authenticate(token)
    rig.directory.deactivate(claims()["sub"])
    assert rig.refused(token) == "account_disabled"


def test_revocation_by_jti_origin_jti_and_subject_sign_out() -> None:
    rig = Rig()
    expiry = T0 + timedelta(minutes=14)
    token = sign(claims())
    sibling = sign(claims(jti="jti-0002"))  # same refresh-token lineage (origin_jti)
    other = sign(claims(jti="jti-0003", origin_jti="origin-0002"))
    rig.revocations.revoke_token("jti-0001", expiry)
    assert rig.refused(token) == "revoked"
    assert rig.service.authenticate(sibling)
    rig.revocations.revoke_origin("origin-0001", expiry)
    assert rig.refused(sibling) == "revoked"
    assert rig.service.authenticate(other)
    rig.revocations.sign_out_subject(claims()["sub"], T0)
    assert rig.refused(other) == "revoked"
    fresh = sign(claims(jti="jti-0004", origin_jti="origin-0003", iat=NOW + 5, exp=NOW + 600))
    rig.clock.now = T0 + timedelta(seconds=10)
    assert rig.service.authenticate(fresh)  # issued after the sign-out


def test_revocation_entries_are_purged_once_the_token_would_have_expired() -> None:
    rig = Rig()
    rig.revocations.revoke_token("jti-0001", T0 + timedelta(minutes=1))
    rig.clock.now = T0 + timedelta(minutes=2)
    rig.revocations.is_revoked(rig.service._verifier.verify(sign(claims(iat=NOW, exp=NOW + 900))))
    assert rig.revocations._tokens == {}


# --- JWKS: rotation, outage, refusals -------------------------------------------------


def test_key_rotation_picks_up_a_new_kid_and_refuses_a_removed_one() -> None:
    fetch = Fetcher(KEYS.jwks(["kid-1"]))
    rig = Rig(fetch)
    assert rig.service.authenticate(sign(claims(), kid="kid-1"))
    new_key = Keys()
    new_key.add("kid-3")
    KEYS.private["kid-3"] = new_key.private["kid-3"]
    try:
        fetch.document = KEYS.jwks(["kid-1", "kid-3"])
        rotated = sign(claims(), kid="kid-3")
        assert rig.refused(rotated) == "unknown_key"  # within the refresh interval
        rig.clock.now = T0 + UNKNOWN_KID_REFRESH_INTERVAL
        assert rig.service.authenticate(rotated)  # new kid picked up
        fetch.document = KEYS.jwks(["kid-3"])  # old key retired
        rig.clock.now = T0 + timedelta(hours=1, seconds=31)
        late = claims(
            iat=int(rig.clock.now.timestamp()) - 60, exp=int(rig.clock.now.timestamp()) + 600
        )
        assert rig.refused(sign(late, kid="kid-1")) == "unknown_key"
        assert rig.service.authenticate(sign(late, kid="kid-3"))
    finally:
        del KEYS.private["kid-3"]


def test_unknown_kids_do_not_amplify_jwks_fetches() -> None:
    fetch = Fetcher(KEYS.jwks())
    rig = Rig(fetch)
    for n in range(20):
        rig.refused(sign(claims(), kid="kid-1", header={"kid": f"nope-{n}"}))
    assert fetch.calls == 1


def test_a_jwks_outage_fails_closed() -> None:
    fetch = Fetcher(KEYS.jwks())
    fetch.fail = True
    rig = Rig(fetch)
    assert rig.refused(sign(claims())) == "jwks_unavailable"
    calls = fetch.calls
    assert rig.refused(sign(claims())) == "jwks_unavailable"
    assert fetch.calls == calls  # backoff: no fetch storm while it is down


def test_cached_keys_are_used_within_ttl_and_never_past_it() -> None:
    fetch = Fetcher(KEYS.jwks())
    rig = Rig(fetch)
    assert rig.service.authenticate(sign(claims()))
    fetch.fail = True
    rig.clock.now = T0 + timedelta(minutes=30)
    in_ttl = claims(
        iat=int(rig.clock.now.timestamp()) - 60, exp=int(rig.clock.now.timestamp()) + 600
    )
    assert rig.service.authenticate(sign(in_ttl))  # cached keys, refresh not yet due
    rig.clock.now = T0 + timedelta(hours=1, minutes=1)
    past = claims(iat=int(rig.clock.now.timestamp()) - 60, exp=int(rig.clock.now.timestamp()) + 600)
    assert rig.refused(sign(past)) == "jwks_unavailable"  # stale keys never used


@pytest.mark.parametrize(
    "document",
    [
        b"not json",
        b"{}",
        json.dumps({"keys": [{**KEYS.jwks(["kid-1"])["keys"][0], "d": "AAAA"}]}).encode(),
        json.dumps({"keys": [{**KEYS.jwks(["kid-1"])["keys"][0], "alg": "RS384"}]}).encode(),
        json.dumps({"keys": [{**KEYS.jwks(["kid-1"])["keys"][0], "use": "enc"}]}).encode(),
        b" " * (64 * 1024 + 1),
    ],
    ids=["not-json", "no-keys", "private-material", "alg-mismatch", "enc-use", "oversize"],
)
def test_an_unacceptable_jwks_fails_closed(document: bytes) -> None:
    assert Rig(Fetcher(document)).refused(sign(claims())) == "jwks_unavailable"


def test_a_small_rsa_key_in_the_jwks_fails_closed() -> None:
    small = Keys()
    small.add("kid-s", bits=1024)
    assert Rig(Fetcher(small.jwks())).refused(sign(claims(), key=small.private["kid-s"])) == (
        "jwks_unavailable"
    )


def test_the_jwks_url_must_be_https_and_a_local_file_works(tmp_path: Path) -> None:
    with pytest.raises(OidcConfigurationError):
        https_fetcher("http://cognito-idp.eu-west-2.amazonaws.com/x/.well-known/jwks.json")
    path = tmp_path / "jwks.json"
    path.write_text(json.dumps(KEYS.jwks()), encoding="utf-8")
    assert Rig(file_fetcher(path)).service.authenticate(sign(claims()))
    assert Rig(file_fetcher(tmp_path / "missing.json")).refused(sign(claims())) == (
        "jwks_unavailable"
    )


# --- profile and settings ------------------------------------------------------------


def test_the_profile_refuses_unsafe_configuration() -> None:
    for overrides in (
        {"require_pool_mfa": False},
        {"max_token_lifetime": timedelta(hours=2)},
        {"max_token_lifetime": timedelta(minutes=1)},
        {"clock_skew": timedelta(minutes=5)},
        {"role_groups": {"g": Role.ADMIN}},
        {
            "role_groups": {
                "tenant:x": Role.ADMIN,
                "a": Role.DEVELOPER,
                "b": Role.ANALYST,
                "c": Role.AUDITOR,
            }
        },
    ):
        with pytest.raises(OidcConfigurationError):
            profile(**overrides)
    with pytest.raises(OidcConfigurationError):
        cognito_profile(REGION, POOL, frozenset(), ENVIRONMENT)
    with pytest.raises(OidcConfigurationError):
        cognito_profile(REGION, POOL, frozenset({CLIENT}), "Prod Env")


def cognito_env(root: Path, **extra: str) -> dict[str, str]:
    values = {
        "PANASA_FACTORY_AUTH": "cognito",
        "PANASA_COGNITO_REGION": REGION,
        "PANASA_COGNITO_USER_POOL_ID": POOL,
        "PANASA_COGNITO_APP_CLIENT_IDS": CLIENT,
        "PANASA_COGNITO_REQUIRE_POOL_MFA": "true",
        "PANASA_FACTORY_ENVIRONMENT_SCOPE": ENVIRONMENT,
        "PANASA_TENANT_CREDENTIALS_DIR": str(root / "credentials"),
        "PANASA_DB_HOST": "127.0.0.1",
        "PANASA_DB_NAME": "unused",
    }
    values.update(extra)
    return factory_env(root, **values)


def test_cognito_settings_load_with_the_derived_issuer_and_jwks_url(tmp_path: Path) -> None:
    settings = load_settings(cognito_env(tmp_path))
    assert settings.auth_mode == "cognito"
    assert settings.cognito is not None
    assert settings.cognito.profile.issuer == ISSUER
    assert settings.cognito.jwks_url == ISSUER + "/.well-known/jwks.json"
    assert settings.cognito.profile.max_token_lifetime == timedelta(minutes=60)


@pytest.mark.parametrize(
    ("extra", "reason"),
    [
        ({"PANASA_COGNITO_REQUIRE_POOL_MFA": ""}, "PANASA_COGNITO_REQUIRE_POOL_MFA"),
        ({"PANASA_COGNITO_REQUIRE_POOL_MFA": "false"}, "PANASA_COGNITO_REQUIRE_POOL_MFA"),
        ({"PANASA_COGNITO_JWKS_URL": "http://x.example/jwks"}, "PANASA_COGNITO_JWKS_URL"),
        ({"PANASA_COGNITO_APP_CLIENT_IDS": ""}, "PANASA_COGNITO_APP_CLIENT_IDS"),
        ({"PANASA_FACTORY_ENVIRONMENT_SCOPE": ""}, "PANASA_FACTORY_ENVIRONMENT_SCOPE"),
        ({"PANASA_COGNITO_MAX_TOKEN_LIFETIME_SECONDS": "7200"}, "MAX_TOKEN_LIFETIME"),
        ({"PANASA_COGNITO_USER_POOL_ID": "us-east-1_X"}, "cognito_user_pool_id_invalid"),
        ({"PANASA_NEW_USER_PASSWORD": "synthetic password"}, "local_auth_configuration_active"),
        ({"PANASA_FACTORY_AUTH": "oauth"}, "PANASA_FACTORY_AUTH"),
    ],
)
def test_cognito_settings_refusals(tmp_path: Path, extra: dict[str, str], reason: str) -> None:
    with pytest.raises(SettingsError) as caught:
        load_settings(cognito_env(tmp_path, **extra))
    assert reason in str(caught.value)


@pytest.mark.parametrize("material", ["accounts.sqlite", "token_key"])
def test_cognito_mode_refuses_to_start_beside_local_auth_material(
    tmp_path: Path, material: str
) -> None:
    env = cognito_env(tmp_path)
    data = Path(env["PANASA_FACTORY_DATA_DIR"])
    data.mkdir(parents=True)
    (data / material).write_bytes(b"x")
    with pytest.raises(SettingsError, match="local_auth_configuration_active"):
        load_settings(env)


def test_local_mode_refuses_identity_provider_settings(tmp_path: Path) -> None:
    env = cognito_env(tmp_path)
    env.pop("PANASA_FACTORY_AUTH")
    with pytest.raises(SettingsError, match="auth_mode_ambiguous"):
        load_settings(env)


@pytest.mark.parametrize(
    "override", [{"RUNTIME_ENVIRONMENT": "production"}, {"PANASA_DEPLOYMENT_TARGET": "panasa_aws"}]
)
def test_production_and_non_local_targets_are_still_refused_in_both_modes(
    tmp_path: Path, override: dict[str, str]
) -> None:
    with pytest.raises(LocalAuthRefusedError):
        load_settings({**cognito_env(tmp_path), **override})
    local = cognito_env(tmp_path)
    for key in [k for k in local if "COGNITO" in k or k.startswith("PANASA_FACTORY_E")]:
        local.pop(key)
    local.pop("PANASA_FACTORY_AUTH")
    with pytest.raises(LocalAuthRefusedError):
        load_settings({**local, **override})


def test_cognito_mode_requires_an_identity_provider_account_directory(tmp_path: Path) -> None:
    with pytest.raises(SettingsError, match="account_directory_not_configured"):
        build_services(cognito_env(tmp_path))
    assert not (Path(cognito_env(tmp_path)["PANASA_FACTORY_DATA_DIR"]) / "token_key").exists()


def test_audit_attributes_carry_correlation_ids_but_never_the_token() -> None:
    correlation = AuthCorrelation("cognito", "sub-1", "jti-1", None, CLIENT)
    assert correlation.audit_attributes() == {
        "auth_method": "cognito",
        "auth_subject": "sub-1",
        "auth_token_id": "jti-1",
        "auth_client_id": CLIENT,
    }
    bind_auth(correlation)
    try:
        assert current_auth() is correlation
    finally:
        bind_auth(None)


# --- wiring through the FastAPI app (shared local PostgreSQL test cluster) -------------

SUBJECTS = {
    "admin": ("aaaaaaaa-0000-0000-0000-000000000001", "tenant-a", Role.ADMIN),
    "dev": ("aaaaaaaa-0000-0000-0000-000000000002", "tenant-a", Role.DEVELOPER),
    "auditor": ("aaaaaaaa-0000-0000-0000-000000000003", "tenant-a", Role.AUDITOR),
    "dev_b": ("aaaaaaaa-0000-0000-0000-000000000004", "tenant-b", Role.DEVELOPER),
}


def bearer(name: str, **overrides: Any) -> str:
    subject, tenant, role = SUBJECTS[name]
    now = int(datetime.now(UTC).timestamp())
    groups = [f"panasa-{role.value}", f"tenant:{tenant}:env:{ENVIRONMENT}"]
    payload = claims(
        sub=subject, iat=now - 30, exp=now + 600, jti=f"jti-{name}", **{"cognito:groups": groups}
    )
    payload.update(overrides)
    return sign(payload)


async def cognito_factory(root: Path) -> tuple[Any, Any, InMemoryAccountDirectory, Any]:
    database = FactoryDatabase(root)
    await database.create()
    DATABASES_BY_ROOT[root] = database
    directory = InMemoryAccountDirectory()
    for name, (subject, tenant, role) in SUBJECTS.items():
        directory.provision(subject, tenant, f"{name}@{tenant}.test", role)
    revocations = InMemoryRevocationList()
    env = cognito_env(root, **database.env())
    services = build_services(
        env,
        identity=IdentityComponents(directory, revocations, jwks_fetch=Fetcher(KEYS.jwks())),
    )
    ring = FileKeyRing(services.settings.data_dir / "operator_assertion")
    await database.register_signing_keys(ring.issuer, sorted(ring.trust_document()["keys"]))
    LIVE.append(services)
    await asyncio.to_thread(services.registry.seed)
    return services, create_app(services, restore=False), directory, revocations


async def test_cognito_mode_wiring_through_the_api(tmp_path: Path) -> None:
    services, app, directory, revocations = await cognito_factory(tmp_path)
    assert not services.settings.accounts_database.exists()  # no LOCAL_MOCK store
    assert not services.settings.token_key.exists()

    status, body = await call(
        app, "POST", "/api/v1/auth/login", body={"email": "a@b.test", "password": "x" * 12}
    )
    assert (status, body) == (410, {"detail": "login_via_identity_provider"})
    status, body = await call(app, "POST", "/api/v1/auth/refresh", body={"refresh_token": "x"})
    assert (status, body) == (410, {"detail": "login_via_identity_provider"})

    status, me = await call(app, "GET", "/api/v1/auth/me", token=bearer("dev"))
    assert status == 200
    assert me == {
        "id": SUBJECTS["dev"][0],
        "email": "dev@tenant-a.test",
        "role": "developer",
        "tenant_id": "tenant-a",
        "is_active": True,
    }

    status, _ = await call(app, "GET", "/api/v1/agents", token=bearer("auditor"))
    assert status == 200
    status, _ = await call(
        app, "POST", "/api/v1/agents", body=wizard_body(), token=bearer("auditor")
    )
    assert status == 403  # auditor stays read-only
    status, created = await call(
        app, "POST", "/api/v1/agents", body=wizard_body(), token=bearer("dev")
    )
    assert status == 201, created
    status, _ = await call(
        app, "GET", f"/api/v1/agents/{created['agent_id']}", token=bearer("dev_b")
    )
    assert status == 404  # tenant isolation unchanged

    events = await asyncio.to_thread(services.audit.events, "tenant-a")
    agent_created = [e for e in events if e["event_type"] == "agent.created"][-1]
    attributes = agent_created["attributes"]
    assert attributes["auth_method"] == "cognito"
    assert attributes["auth_subject"] == SUBJECTS["dev"][0]
    assert attributes["auth_token_id"] == "jti-dev"
    assert attributes["auth_client_id"] == CLIENT
    assert bearer("dev") not in json.dumps(events)  # the token is never recorded

    # refusals answer a bare 401
    for token in (
        bearer("dev", client_id=OTHER_CLIENT),
        bearer("dev", token_use="id"),
        bearer("dev", **{"cognito:groups": ["panasa-developer", "tenant:tenant-a:env:prod"]}),
        bearer("dev", **{"cognito:groups": ["panasa-admin", f"tenant:tenant-a:env:{ENVIRONMENT}"]}),
        "pft1.local.token",
    ):
        status, body = await call(app, "GET", "/api/v1/agents", token=token)
        assert (status, body) == (401, {"detail": "Not authenticated"})

    revocations.revoke_token("jti-auditor", datetime.now(UTC) + timedelta(minutes=15))
    status, _ = await call(app, "GET", "/api/v1/agents", token=bearer("auditor"))
    assert status == 401
    directory.deactivate(SUBJECTS["dev"][0])
    status, _ = await call(app, "GET", "/api/v1/agents", token=bearer("dev"))
    assert status == 401
