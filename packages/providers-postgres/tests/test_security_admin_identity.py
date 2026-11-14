"""K2E2-F4a (D16-C, 2026-11-13): the customer identity-provider contract for registering
individual security administrators. Keys are generated locally; no live IdP. Database tests use
a DISPOSABLE database with gated 0025.

Proven: only a correctly signed, fresh, MFA-asserted, individual, unambiguous, in-scope
assertion produces a registration; manual MFA input is impossible through the provisioner; an
assertion is single-use; one IdP subject is never two logins or people; the database refuses a
stale authentication and an assertion-less call; and the recorded assertion id and digest let
the customer correlate the registration with the IdP sign-in log."""

import base64
import hashlib
import json
import secrets
from collections.abc import AsyncIterator
from datetime import UTC, datetime, timedelta
from typing import Any

import asyncpg
import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa, utils

from panasa_providers_postgres.connection import connect
from panasa_providers_postgres.migrations import migrate
from panasa_providers_postgres.security_admin_identity import (
    IdentityAssertionError,
    IdentityContract,
    PgSecurityAdminProvisioner,
    VerifiedAdminIdentity,
    keys_from_jwks,
    verify_admin_assertion,
)
from tests.conftest import ProvisionedDatabase, create_database, drop_database
from tests.test_recovery_identity_and_floor import ENV, GATES, Logins

ISSUER = "https://idp.customer.test"
AUDIENCE = "panasa-security-administration"
NOW = datetime(2026, 11, 13, 12, 0, tzinfo=UTC)
EC_KEY = ec.generate_private_key(ec.SECP256R1())
RSA_KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
OTHER_KEY = ec.generate_private_key(ec.SECP256R1())


def pem(key: Any) -> str:
    return (
        key.public_key()
        .public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
        .decode("ascii")
    )


CONTRACT = IdentityContract(
    issuer=ISSUER,
    audience=AUDIENCE,
    keys={"ec-1": pem(EC_KEY), "rsa-1": pem(RSA_KEY)},
    amr_to_mfa_method={"hwk": "webauthn", "otp": "totp"},
    required_acr=frozenset({"urn:customer:aal3"}),
    shared_deny_list=frozenset({"secops-shared", "sub-shared"}),
)


def b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def sign(claims: dict[str, Any], *, kid: str = "ec-1", alg: str = "ES256", key: Any = None) -> str:
    header = b64(json.dumps({"alg": alg, "kid": kid, "typ": "JWT"}).encode())
    payload = b64(json.dumps(claims).encode())
    signing_input = f"{header}.{payload}".encode()
    if alg == "RS256":
        signature = (key or RSA_KEY).sign(signing_input, padding.PKCS1v15(), hashes.SHA256())
    elif alg == "ES256":
        r, s = utils.decode_dss_signature(
            (key or EC_KEY).sign(signing_input, ec.ECDSA(hashes.SHA256()))
        )
        signature = r.to_bytes(32, "big") + s.to_bytes(32, "big")
    else:
        signature = b""
    return f"{header}.{payload}.{b64(signature)}"


def claims(**overrides: Any) -> dict[str, Any]:
    now = int(overrides.pop("_now", NOW).timestamp())
    base: dict[str, Any] = {
        "iss": ISSUER,
        "aud": [AUDIENCE],
        "sub": f"sub-{secrets.token_hex(4)}",
        "iat": now,
        "exp": now + 300,
        "auth_time": now - 60,
        "jti": f"jti-{secrets.token_hex(8)}",
        "amr": ["pwd", "hwk"],
        "acr": "urn:customer:aal3",
        "employee_id": f"E{secrets.token_hex(3)}",
        "account_type": "individual",
        "panasa_secadmin_scopes": ["tenant-id1/production"],
        "sid": "session-1",
    }
    base.update(overrides)
    return {k: v for k, v in base.items() if v is not None}


def verify(token: str, now: datetime = NOW) -> VerifiedAdminIdentity:
    return verify_admin_assertion(token, CONTRACT, now=lambda: now)


# --- the assertion -------------------------------------------------------------------------------


def test_a_valid_es256_and_rs256_assertion_is_verified() -> None:
    c = claims()
    token = sign(c)
    identity = verify(token)
    assert identity.person_id == c["employee_id"] and identity.subject == c["sub"]
    assert identity.mfa_method == "webauthn" and identity.assertion_id == c["jti"]
    assert identity.assertion_sha256 == hashlib.sha256(token.encode()).hexdigest()
    assert identity.scopes == {("tenant-id1", "production")} and identity.session_id == "session-1"
    assert verify(sign(claims(amr=["otp"]), kid="rsa-1", alg="RS256")).mfa_method == "totp"


@pytest.mark.parametrize(
    ("token_factory", "reason"),
    [
        (lambda: sign(claims(), key=OTHER_KEY), "bad_signature"),
        (lambda: sign(claims(), kid="unknown"), "unknown_key"),
        (lambda: sign(claims(), alg="none"), "algorithm_not_allowed"),
        (lambda: sign(claims(), alg="HS256"), "algorithm_not_allowed"),
        (lambda: sign(claims(), kid="rsa-1", alg="ES256"), "key_algorithm_mismatch"),
        (lambda: sign(claims(iss="https://evil.test")), "wrong_issuer"),
        (lambda: sign(claims(aud=["someone-else"])), "wrong_audience"),
        (lambda: sign(claims(exp=int(NOW.timestamp()) - 120)), "expired"),
        (lambda: sign(claims(iat=int(NOW.timestamp()) + 600)), "issued_in_the_future"),
        (
            lambda: sign(claims(auth_time=int((NOW - timedelta(minutes=11)).timestamp()))),
            "authentication_not_fresh",
        ),
        (lambda: sign(claims(auth_time=None)), "claim_auth_time_missing"),
        (lambda: sign(claims(jti=None)), "claim_jti_missing"),
        (lambda: sign(claims(amr=["pwd"])), "mfa_not_asserted"),
        (lambda: sign(claims(amr=None)), "mfa_not_asserted"),
        (lambda: sign(claims(acr="urn:customer:aal1")), "acr_insufficient"),
        (lambda: sign(claims(account_type="shared")), "not_an_individual_account"),
        (lambda: sign(claims(account_type=None)), "not_an_individual_account"),
        (lambda: sign(claims(employee_id=None)), "claim_person_missing"),
        (lambda: sign(claims(employee_id=["E1", "E2"])), "ambiguous_person"),
        (lambda: sign(claims(employee_id="secops-shared")), "shared_identity"),
        (lambda: sign(claims(sub="sub-shared")), "shared_identity"),
        (lambda: sign(claims(panasa_secadmin_scopes=None)), "claim_scope_missing"),
        (lambda: sign(claims(panasa_secadmin_scopes=["tenant/staging"])), "claim_scope_invalid"),
        (lambda: "not.a-token", "malformed"),
    ],
)
def test_assertions_that_must_be_refused(token_factory: Any, reason: str) -> None:
    with pytest.raises(IdentityAssertionError) as exc:
        verify(token_factory())
    assert exc.value.reason == reason


def test_a_tampered_payload_breaks_the_signature() -> None:
    header, _, signature = sign(claims()).split(".")
    forged = b64(json.dumps(claims(employee_id="E-attacker")).encode())
    with pytest.raises(IdentityAssertionError, match="bad_signature"):
        verify(f"{header}.{forged}.{signature}")


def test_a_critical_header_is_refused() -> None:
    header = b64(json.dumps({"alg": "ES256", "kid": "ec-1", "crit": ["x"]}).encode())
    _, payload, signature = sign(claims()).split(".")
    with pytest.raises(IdentityAssertionError, match="critical_header"):
        verify(f"{header}.{payload}.{signature}")


def test_the_contract_itself_is_validated() -> None:
    with pytest.raises(IdentityAssertionError, match="contract_mfa_mapping_invalid"):
        IdentityContract(ISSUER, AUDIENCE, {"k": pem(EC_KEY)}, {"pwd": "password"})
    with pytest.raises(IdentityAssertionError, match="contract_auth_age_above_database_limit"):
        IdentityContract(
            ISSUER,
            AUDIENCE,
            {"k": pem(EC_KEY)},
            {"hwk": "webauthn"},
            max_auth_age=timedelta(minutes=30),
        )
    with pytest.raises(IdentityAssertionError, match="contract_incomplete"):
        IdentityContract("http://plain", AUDIENCE, {"k": pem(EC_KEY)}, {"hwk": "webauthn"})


# --- registration against the database -----------------------------------------------------------

World = tuple[ProvisionedDatabase, Logins]


@pytest.fixture(scope="module")
async def world() -> AsyncIterator[World]:
    db = await create_database()
    migrator = await db.connection("panasa_migrator")
    try:
        assert await migrate(migrator, activate=GATES) == [24, 25]
    finally:
        await migrator.close()
    logins = Logins(db)
    try:
        yield db, logins
    finally:
        await drop_database(db)
        await logins.drop()


def live(**overrides: Any) -> VerifiedAdminIdentity:
    """An assertion verified NOW (the database checks freshness against its own clock)."""
    now = datetime.now(UTC)
    return verify(sign(claims(_now=now, **overrides)), now=now)


async def test_a_verified_identity_registers_and_is_correlatable(world: World) -> None:
    db, logins = world
    role, _ = await logins.create("secadm", "panasa_secadmin")
    identity = live(panasa_secadmin_scopes=["tenant-id2/production"])
    await PgSecurityAdminProvisioner(db.settings("panasa_provisioner")).register(
        role, identity, "tenant-id2", ENV
    )
    connection = await db.connection("postgres")
    try:
        row = await connection.fetchrow(
            "SELECT * FROM panasa.trust_identity_assertions WHERE assertion_id = $1",
            identity.assertion_id,
        )
        history = await connection.fetchval(
            "SELECT reason FROM panasa.trust_version_floor_history WHERE tenant_id = "
            "'tenant-id2' AND action = 'admin_registered'"
        )
    finally:
        await connection.close()
    assert row["assertion_sha256"] == identity.assertion_sha256
    assert row["idp_subject"] == identity.subject and row["login"] == role
    assert identity.assertion_id in history  # correlate with the IdP sign-in log


async def test_the_provisioner_never_registers_an_ungranted_scope(world: World) -> None:
    db, logins = world
    role, _ = await logins.create("secadm", "panasa_secadmin")
    with pytest.raises(IdentityAssertionError, match="scope_not_granted"):
        await PgSecurityAdminProvisioner(db.settings("panasa_provisioner")).register(
            role, live(), "tenant-other", ENV
        )


async def test_an_assertion_is_used_once(world: World) -> None:
    db, logins = world
    first, _ = await logins.create("secadm", "panasa_secadmin")
    second, _ = await logins.create("secadm", "panasa_secadmin")
    identity = live(panasa_secadmin_scopes=["tenant-id3/production"])
    provisioner = PgSecurityAdminProvisioner(db.settings("panasa_provisioner"))
    await provisioner.register(first, identity, "tenant-id3", ENV)
    with pytest.raises(asyncpg.RaiseError, match=r"replay refused|ambiguous"):
        await provisioner.register(second, identity, "tenant-id3", ENV)
    with pytest.raises(asyncpg.RaiseError, match="replay refused"):
        await provisioner.register(first, identity, "tenant-id3", ENV)  # even the same login


async def test_one_idp_subject_is_never_two_logins_or_people(world: World) -> None:
    db, logins = world
    first, _ = await logins.create("secadm", "panasa_secadmin")
    second, _ = await logins.create("secadm", "panasa_secadmin")
    provisioner = PgSecurityAdminProvisioner(db.settings("panasa_provisioner"))
    scope = ["tenant-id4/production"]
    await provisioner.register(
        first,
        live(sub="sub-dana", employee_id="E-dana", panasa_secadmin_scopes=scope),
        "tenant-id4",
        ENV,
    )
    with pytest.raises(asyncpg.RaiseError, match="ambiguous identity"):  # a second login
        await provisioner.register(
            second,
            live(sub="sub-dana", employee_id="E-dana2", panasa_secadmin_scopes=scope),
            "tenant-id4",
            ENV,
        )
    with pytest.raises(asyncpg.RaiseError, match="ambiguous identity"):  # another person label
        await provisioner.register(
            first,
            live(sub="sub-dana", employee_id="E-other", panasa_secadmin_scopes=scope),
            "tenant-id4",
            ENV,
        )
    with pytest.raises(asyncpg.RaiseError, match="ambiguous identity"):  # login re-bound
        await provisioner.register(
            first,
            live(sub="sub-eve", employee_id="E-dana", panasa_secadmin_scopes=scope),
            "tenant-id4",
            ENV,
        )


async def test_the_database_refuses_stale_or_assertion_less_registrations(world: World) -> None:
    db, logins = world
    role, _ = await logins.create("secadm", "panasa_secadmin")
    provisioner = await db.connection("panasa_provisioner")
    call = (
        "SELECT panasa.register_security_administrator($1, 'E-frank', 'https://idp.customer.test', "
        "'sub-frank', 'webauthn', $2, 'tenant-id5', 'production', $3, $4)"
    )
    digest = hashlib.sha256(b"x").hexdigest()
    try:
        with pytest.raises(asyncpg.RaiseError, match="not fresh"):
            await provisioner.execute(
                call, role, datetime.now(UTC) - timedelta(minutes=16), "jti-stale-1", digest
            )
        with pytest.raises(asyncpg.RaiseError, match="assertion reference"):
            await provisioner.execute(call, role, datetime.now(UTC), None, None)
        with pytest.raises(asyncpg.RaiseError, match="assertion reference"):
            await provisioner.execute(call, role, datetime.now(UTC), "jti-bad-digest", "zz")
    finally:
        await provisioner.close()


async def test_the_assertion_record_is_append_only(world: World) -> None:
    db = world[0]
    connection = await db.connection("panasa_migrator")
    try:
        with pytest.raises(asyncpg.PostgresError):
            await connection.execute("DELETE FROM panasa.trust_identity_assertions")
        with pytest.raises(asyncpg.PostgresError):
            await connection.execute(
                "UPDATE panasa.trust_identity_assertions SET assertion_sha256 = repeat('0', 64)"
            )
    finally:
        await connection.close()


def test_the_provisioner_accepts_only_a_verified_identity() -> None:
    import asyncio

    class Forged:
        scopes = frozenset({("t", "production")})

    provisioner = PgSecurityAdminProvisioner(None)  # type: ignore[arg-type]
    with pytest.raises(IdentityAssertionError, match="unverified_identity"):
        asyncio.run(provisioner.register("login", Forged(), "t", "production"))  # type: ignore[arg-type]


# --- IdP acceptance checklist (local fixtures): rotation, JWKS, algorithms, expiry, duties ------


def jwk(key: Any, kid: str, **extra: Any) -> dict[str, Any]:
    numbers = key.public_key().public_numbers()
    if isinstance(key, ec.EllipticCurvePrivateKey):
        size = 32
        out = {
            "kty": "EC",
            "crv": "P-256",
            "x": b64(numbers.x.to_bytes(size, "big")),
            "y": b64(numbers.y.to_bytes(size, "big")),
        }
    else:
        n = numbers.n
        out = {
            "kty": "RSA",
            "n": b64(n.to_bytes((n.bit_length() + 7) // 8, "big")),
            "e": b64(numbers.e.to_bytes(3, "big")),
        }
    return {**out, "kid": kid, "use": "sig", **extra}


def contract_with(keys: dict[str, str]) -> IdentityContract:
    return IdentityContract(
        issuer=ISSUER,
        audience=AUDIENCE,
        keys=keys,
        amr_to_mfa_method={"hwk": "webauthn"},
        required_acr=frozenset({"urn:customer:aal3"}),
    )


def test_signing_key_rotation_through_the_published_key_set() -> None:
    new_key = ec.generate_private_key(ec.SECP256R1())
    overlap = contract_with(
        keys_from_jwks({"keys": [jwk(EC_KEY, "2026-q3"), jwk(new_key, "2026-q4")]})
    )
    old_token = sign(claims(), kid="2026-q3")
    new_token = sign(claims(), kid="2026-q4", key=new_key)
    for token in (old_token, new_token):  # during the overlap both verify
        assert verify_admin_assertion(token, overlap, now=lambda: NOW).person_id
    after = contract_with(keys_from_jwks({"keys": [jwk(new_key, "2026-q4")]}))
    assert verify_admin_assertion(new_token, after, now=lambda: NOW).person_id
    with pytest.raises(IdentityAssertionError, match="unknown_key"):  # the retired key
        verify_admin_assertion(old_token, after, now=lambda: NOW)
    rsa_set = keys_from_jwks({"keys": [jwk(RSA_KEY, "rsa-2026", alg="RS256")]})
    rsa_token = sign(claims(), kid="rsa-2026", alg="RS256")
    assert verify_admin_assertion(rsa_token, contract_with(rsa_set), now=lambda: NOW).subject


@pytest.mark.parametrize(
    ("jwks", "reason"),
    [
        ({"keys": []}, "jwks_empty"),
        ({"keys": [jwk(EC_KEY, "a"), jwk(EC_KEY, "a")]}, "jwks_duplicate_kid"),
        ({"keys": [{**jwk(EC_KEY, "a"), "d": "secret"}]}, "jwks_private_key_material"),
        ({"keys": [jwk(EC_KEY, "a", use="enc")]}, "jwks_key_not_for_signing"),
        ({"keys": [{"kty": "oct", "kid": "h", "k": "c2VjcmV0"}]}, "jwks_private_key_material"),
        ({"keys": [{"kty": "OKP", "kid": "o", "crv": "Ed25519", "x": "AA"}]}, "jwks_key_type"),
        ({"keys": [jwk(EC_KEY, "a", alg="RS256")]}, "jwks_key_algorithm_mismatch"),
        ({"keys": [{**jwk(EC_KEY, "a"), "crv": "P-384"}]}, "jwks_key_algorithm_mismatch"),
        (
            {"keys": [jwk(rsa.generate_private_key(public_exponent=65537, key_size=1024), "w")]},
            "jwks_rsa_key_too_small",
        ),
        (
            {"keys": [{"kty": "EC", "kid": "a", "crv": "P-256", "x": "AA", "y": "AA"}]},
            "jwks_malformed",
        ),
        ({"keys": [{**jwk(EC_KEY, "a"), "kid": ""}]}, "jwks_kid_missing"),
    ],
)
def test_unacceptable_published_keys_are_refused(jwks: dict[str, Any], reason: str) -> None:
    with pytest.raises(IdentityAssertionError, match=reason):
        keys_from_jwks(jwks)


def test_a_weak_rsa_key_in_the_contract_is_refused() -> None:
    weak = rsa.generate_private_key(public_exponent=65537, key_size=1024)
    contract = contract_with({"weak": pem(weak)})
    with pytest.raises(IdentityAssertionError, match="key_algorithm_mismatch"):
        verify_admin_assertion(
            sign(claims(), kid="weak", alg="RS256", key=weak), contract, now=lambda: NOW
        )


def test_expiry_and_not_before_respect_the_clock_skew_exactly() -> None:
    now = int(NOW.timestamp())
    assert verify(sign(claims(exp=now - 30)))  # within the 60 s skew
    with pytest.raises(IdentityAssertionError, match="expired"):
        verify(sign(claims(exp=now - 61)))
    with pytest.raises(IdentityAssertionError, match="not_yet_valid"):
        verify(sign(claims(nbf=now + 120)))
    assert verify(sign(claims(nbf=now + 30)))


def test_mfa_assurance_mapping_is_explicit() -> None:
    with pytest.raises(IdentityAssertionError, match="mfa_not_asserted"):
        verify(sign(claims(amr=["mfa"])))  # a generic "mfa" is not in the customer's mapping
    assert verify(sign(claims(amr=["otp", "hwk"]))).mfa_method == "totp"  # first mapped value
    with pytest.raises(IdentityAssertionError, match="acr_insufficient"):
        verify(sign(claims(acr=None)))


async def test_provisioning_and_administration_are_separate_duties(world: World) -> None:
    db, logins = world
    connection = await db.connection("postgres")
    try:
        assert not await connection.fetchval(
            "SELECT pg_has_role('panasa_provisioner', 'panasa_secadmin', 'MEMBER')"
        )
    finally:
        await connection.close()
    provisioner = await db.connection("panasa_provisioner")
    try:
        with pytest.raises(asyncpg.InsufficientPrivilegeError):  # provisioning cannot reset
            await provisioner.fetchval(
                "SELECT panasa.request_trust_floor_reset('t', 'production', 0, 'operational', "
                "'{}', 'provisioner tries')"
            )
        with pytest.raises(asyncpg.InsufficientPrivilegeError):
            await provisioner.fetchval("SELECT panasa.approve_trust_floor_reset('tfr-x')")
    finally:
        await provisioner.close()
    role, password = await logins.create("secadm", "panasa_secadmin")
    other, _ = await logins.create("secadm", "panasa_secadmin")
    scope = ["tenant-id6/production"]
    provisioning = PgSecurityAdminProvisioner(db.settings("panasa_provisioner"))
    await provisioning.register(role, live(panasa_secadmin_scopes=scope), "tenant-id6", ENV)
    administrator = await connect(logins.settings(role, password), application_name="t")
    try:  # an administrator can neither register nor deregister administrators
        with pytest.raises(asyncpg.InsufficientPrivilegeError):
            await administrator.fetchval(
                "SELECT panasa.deregister_security_administrator($1)", other
            )
        with pytest.raises(asyncpg.InsufficientPrivilegeError):
            await administrator.fetchval("SELECT panasa.register_trust_audit_exporter($1)", other)
    finally:
        await administrator.close()
