"""K2-D1: customer-SIGNED operator-assertion trust documents (``trust_signed``), the signed
publisher and fetcher (``trust_distribution``), and the SCP defense in depth
(``deploy/aws/k2_trust/scp``). Local only; not wired (``test_trust_distribution``)."""

import base64
import hashlib
import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519

from panasa_decision_authority.trust_distribution import (
    PublishRefusedError,
    TrustFetcher,
    highest_signed_version,
    publish_signed,
)
from panasa_decision_authority.trust_signed import (
    ENVELOPE_FORMAT,
    SIGNED_DOMAIN,
    RootTrust,
    SignedTrustCache,
    SignedTrustError,
    envelope,
    signed_payload,
    verify_envelope,
)
from panasa_decision_authority.trust_v2 import MAX_STALENESS, TrustUnavailableError, parse
from tests.test_trust_distribution import NAME, FakeSSM, ReadOnly

TENANT = "tenant-a"
ENV = "production"
ISSUER = "panasa-factory:tenant-a-production"
T0 = datetime(2026, 11, 11, 12, 0, tzinfo=UTC)
FIXTURE = Path(__file__).parent / "fixtures" / "k2_signed_envelope.json"
SCP = Path(__file__).resolve().parents[2] / "deploy" / "aws" / "k2_trust" / "scp"


def _pem(key: Any) -> str:
    return key.public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    ).decode("ascii")


class RootKey:
    """A customer trust-signing key (in production: KMS, ECDSA P-256, DIGEST mode)."""

    def __init__(self, key_id: str) -> None:
        self.key_id = key_id
        self.private = ec.generate_private_key(ec.SECP256R1())

    def entry(self) -> dict[str, str]:
        return {
            "key_id": self.key_id,
            "algorithm": "ECDSA_P256_SHA256",
            "public_key_pem": _pem(self.private.public_key()),
        }

    def sign(self, document: dict[str, Any], tenant: str = TENANT, env: str = ENV) -> str:
        payload = signed_payload(document, tenant, env)
        signature = self.private.sign(payload, ec.ECDSA(hashes.SHA256()))
        return envelope(payload, self.key_id, signature)


def root_bytes(*keys: RootKey, tenant: str = TENANT, env: str = ENV) -> bytes:
    return json.dumps(
        {
            "format": "panasa.trust-root.v1",
            "tenant_id": tenant,
            "environment": env,
            "keys": [k.entry() for k in keys],
        }
    ).encode("utf-8")


def root(*keys: RootKey) -> RootTrust:
    return RootTrust.from_bytes(root_bytes(*keys))


def document(
    version: int, *, not_after: datetime | None = None, kid: str = "oa-1"
) -> dict[str, Any]:
    pem = _pem(ed25519.Ed25519PrivateKey.generate().public_key())
    return {
        "format": "panasa.operator-assertion-trust.v2",
        "issuer": ISSUER,
        "version": version,
        "not_after": (not_after or T0 + timedelta(days=7)).isoformat(),
        "keys": {
            kid: {
                "alg": "EdDSA",
                "public_key_pem": pem,
                "not_before": (T0 - timedelta(days=1)).isoformat(),
                "not_after": (T0 + timedelta(days=60)).isoformat(),
            }
        },
    }


def cache(trust: RootTrust) -> SignedTrustCache:
    return SignedTrustCache(ISSUER, trust, tenant_id=TENANT, environment=ENV)


# --- cross-package: the KMS signer's real output verifies here ---------------------------


def test_the_constants_match_the_kms_signer() -> None:
    """Pinned in providers-aws ``test_trust_document_signing.py`` too."""
    assert ENVELOPE_FORMAT == "panasa.operator-assertion-trust.signed.v1"
    assert SIGNED_DOMAIN == b"panasa.operator-assertion-trust.signed.v1\n"


def test_an_envelope_produced_by_the_kms_signer_verifies_here() -> None:
    frozen = json.loads(FIXTURE.read_text(encoding="utf-8"))
    trust = RootTrust.from_bytes(json.dumps(frozen["root"]).encode())
    inner = verify_envelope(
        frozen["envelope"].encode(), trust, tenant_id=frozen["tenant_id"], environment=ENV
    )
    assert parse(inner, expected_issuer=frozen["issuer"]).version == 5
    offer = cache(trust).offer(frozen["envelope"].encode(), T0)
    assert offer.accepted, offer


# --- acceptance and rejection ------------------------------------------------------------


def test_a_signed_document_is_accepted_and_serves_keys() -> None:
    signer = RootKey("root-1")
    trust_cache = cache(root(signer))
    assert trust_cache.offer(signer.sign(document(1)).encode(), T0).accepted
    assert trust_cache.key("oa-1", T0) is not None and trust_cache.version == 1


def test_a_forged_document_is_refused() -> None:
    signer, attacker = RootKey("root-1"), RootKey("root-1")  # same key id, another key
    trust_cache = cache(root(signer))
    offer = trust_cache.offer(attacker.sign(document(1)).encode(), T0)
    assert (offer.accepted, offer.reason, offer.security_alert) == (
        False,
        "signature_invalid",
        True,
    )
    stranger = RootKey("root-x")
    assert trust_cache.offer(stranger.sign(document(1)).encode(), T0).reason == "unknown_root_key"
    with pytest.raises(TrustUnavailableError):
        trust_cache.current(T0)  # nothing accepted: fail closed


def test_an_altered_document_is_refused() -> None:
    signer = RootKey("root-1")
    raw = json.loads(signer.sign(document(1)))
    payload = base64.b64decode(raw["payload_b64"]).replace(b'"version":1', b'"version":9')
    raw["payload_b64"] = base64.b64encode(payload).decode()
    offer = cache(root(signer)).offer(json.dumps(raw).encode(), T0)
    assert offer.reason == "signature_invalid"


def test_a_replayed_older_document_and_a_conflicting_one_are_refused() -> None:
    signer = RootKey("root-1")
    trust_cache = cache(root(signer))
    old = signer.sign(document(1))
    assert trust_cache.offer(old.encode(), T0).accepted
    assert trust_cache.offer(signer.sign(document(2)).encode(), T0).accepted
    assert trust_cache.offer(old.encode(), T0).reason == "version_rollback"
    assert trust_cache.offer(signer.sign(document(2)).encode(), T0).reason == "version_conflict"
    assert trust_cache.version == 2


@pytest.mark.parametrize(
    ("mutate", "reason"),
    [
        (lambda e: document(1), "unsigned_document_refused"),
        (lambda e: {**e, "algorithm": "EdDSA"}, "algorithm_not_allowed"),
        (lambda e: {**e, "format": "panasa.operator-assertion-trust.signed.v0"}, "unknown_format"),
        (lambda e: {k: v for k, v in e.items() if k != "signature_b64"}, "envelope_invalid"),
    ],
)
def test_downgraded_documents_are_refused(mutate: Any, reason: str) -> None:
    signer = RootKey("root-1")
    raw = json.dumps(mutate(json.loads(signer.sign(document(1))))).encode()
    offer = cache(root(signer)).offer(raw, T0)
    assert not offer.accepted and reason in (offer.reason or "")


def test_a_raw_r_s_signature_is_refused() -> None:
    signer = RootKey("root-1")
    raw = json.loads(signer.sign(document(1)))
    from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

    r, s = decode_dss_signature(base64.b64decode(raw["signature_b64"]))
    raw["signature_b64"] = base64.b64encode(r.to_bytes(32, "big") + s.to_bytes(32, "big")).decode()
    assert cache(root(signer)).offer(json.dumps(raw).encode(), T0).reason == "signature_invalid"


def test_tenant_and_environment_are_bound() -> None:
    signer = RootKey("root-1")
    trust_cache = cache(root(signer))
    assert (
        trust_cache.offer(signer.sign(document(1), tenant="tenant-b").encode(), T0).reason
        == "tenant_mismatch"
    )
    assert (
        trust_cache.offer(signer.sign(document(1), env="test").encode(), T0).reason
        == "environment_mismatch"
    )
    other_scope = RootTrust.from_bytes(root_bytes(signer, tenant="tenant-b"))
    with pytest.raises(SignedTrustError, match="bootstrap_for_another_scope"):
        SignedTrustCache(ISSUER, other_scope, tenant_id=TENANT, environment=ENV)


def test_expiry_and_cache_freshness_fail_closed() -> None:
    signer = RootKey("root-1")
    trust_cache = cache(root(signer))
    expired = signer.sign(document(1, not_after=T0 - timedelta(seconds=1)))
    assert trust_cache.offer(expired.encode(), T0).reason == "document_expired"
    assert trust_cache.offer(signer.sign(document(2)).encode(), T0).accepted
    with pytest.raises(TrustUnavailableError, match="document_stale"):
        trust_cache.current(T0 + MAX_STALENESS + timedelta(seconds=1))


# --- bootstrap verification keys ---------------------------------------------------------


def test_the_bootstrap_file_is_pinned_public_and_bounded(tmp_path: Path) -> None:
    keys = [RootKey(f"root-{i}") for i in range(5)]
    raw = root_bytes(keys[0])
    path = tmp_path / "trust-root.json"
    path.write_bytes(raw)
    RootTrust.from_file(path, expected_sha256=hashlib.sha256(raw).hexdigest())
    with pytest.raises(SignedTrustError, match="bootstrap_digest_mismatch"):
        RootTrust.from_file(path, expected_sha256="0" * 64)  # changed without a redeploy
    with pytest.raises(SignedTrustError, match="bootstrap_key_count"):
        RootTrust.from_bytes(root_bytes(*keys))
    private_pem = (
        keys[0]
        .private.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
        .decode()
    )
    leaked = json.loads(raw)
    leaked["keys"][0]["public_key_pem"] = private_pem
    with pytest.raises(SignedTrustError, match="bootstrap_private_key_refused"):
        RootTrust.from_bytes(json.dumps(leaked).encode())
    with pytest.raises(SignedTrustError, match="bootstrap_unreadable"):
        RootTrust.from_file(tmp_path / "missing.json")
    ed = json.loads(raw)
    ed["keys"][0]["public_key_pem"] = _pem(ed25519.Ed25519PrivateKey.generate().public_key())
    with pytest.raises(SignedTrustError, match="bootstrap_invalid_key"):
        RootTrust.from_bytes(json.dumps(ed).encode())


def test_root_key_rotation_needs_no_gap() -> None:
    old, new = RootKey("root-2026"), RootKey("root-2027")
    overlap = cache(root(old, new))  # step 1: both keys deployed
    assert overlap.offer(old.sign(document(1)).encode(), T0).accepted
    assert overlap.offer(new.sign(document(2)).encode(), T0).accepted  # step 2: sign with new
    after = cache(root(new))  # step 3: old key removed (redeploy)
    assert after.offer(new.sign(document(3)).encode(), T0).accepted
    assert after.offer(old.sign(document(4)).encode(), T0).reason == "unknown_root_key"


def test_root_key_compromise_recovery() -> None:
    """A stolen root key can sign until the customer removes it from the bootstrap file.
    After the redeploy every document it signs is refused, and workloads fail closed until a
    document signed by a remaining key is published."""
    compromised, spare = RootKey("root-a"), RootKey("root-b")
    before = cache(root(compromised, spare))
    assert before.offer(compromised.sign(document(50)).encode(), T0).accepted  # the exposure
    after = cache(root(spare))
    assert after.offer(compromised.sign(document(51)).encode(), T0).reason == "unknown_root_key"
    with pytest.raises(TrustUnavailableError):
        after.current(T0)
    assert after.offer(spare.sign(document(52)).encode(), T0).accepted


# --- signed publisher and fetcher --------------------------------------------------------


def test_the_publisher_writes_only_documents_the_workloads_would_accept() -> None:
    signer = RootKey("root-1")
    trust = root(signer)
    ssm = FakeSSM()
    kwargs: dict[str, Any] = {
        "issuer": ISSUER,
        "root": trust,
        "tenant_id": TENANT,
        "environment": ENV,
    }
    assert publish_signed(ssm, NAME, signer.sign(document(1)), now=T0, **kwargs) == 1
    for bad, reason in (
        (RootKey("root-1").sign(document(2)), "signature_invalid"),
        (signer.sign(document(2), tenant="tenant-b"), "tenant_mismatch"),
        (signer.sign(document(2, not_after=T0)), "document_expired"),
        (signer.sign(document(1)), "version_not_above_published"),
        (json.dumps(document(2)), "unsigned_document_refused"),
    ):
        with pytest.raises(PublishRefusedError, match=reason):
            publish_signed(ssm, NAME, bad, now=T0, **kwargs)
    assert len(ssm.values) == 1


def test_an_ssm_writer_cannot_forge_or_block_the_version_sequence() -> None:
    """Writing the parameter is not enough: a forged huge version is ignored by the reader and
    by the publisher's version computation; the customer's next real version still lands."""
    signer = RootKey("root-1")
    trust = root(signer)
    ssm = FakeSSM()
    kwargs: dict[str, Any] = {
        "issuer": ISSUER,
        "root": trust,
        "tenant_id": TENANT,
        "environment": ENV,
    }
    publish_signed(ssm, NAME, signer.sign(document(1)), now=T0, **kwargs)
    ssm.put(NAME, RootKey("root-1").sign(document(10**9)))  # an SSM writer's forgery
    assert highest_signed_version(ssm, NAME, **kwargs) == 1
    fetcher = TrustFetcher(ReadOnly(ssm), NAME, ISSUER, cache=cache(trust))
    with pytest.raises(TrustUnavailableError):
        fetcher.start(T0)  # the current value is the forgery: fail closed
    assert fetcher.alerts == ["signature_invalid"]
    publish_signed(ssm, NAME, signer.sign(document(2)), now=T0, **kwargs)
    fetcher.refresh(T0)
    assert fetcher.cache.version == 2 and fetcher.key("oa-1", T0) is not None


def test_signed_fetcher_start_fails_closed_when_the_store_is_down() -> None:
    signer = RootKey("root-1")
    ssm = FakeSSM()
    publish_signed(
        ssm,
        NAME,
        signer.sign(document(1)),
        issuer=ISSUER,
        root=root(signer),
        tenant_id=TENANT,
        environment=ENV,
        now=T0,
    )
    ssm.down = True
    fetcher = TrustFetcher(ReadOnly(ssm), NAME, ISSUER, cache=cache(root(signer)))
    with pytest.raises(TrustUnavailableError):
        fetcher.start(T0)
    ssm.down = False
    fetcher.start(T0)


# --- SCP defense in depth (static) -------------------------------------------------------


def _scp() -> Any:
    text = (SCP / "trust_document_guard.json.tpl").read_text(encoding="utf-8")
    for key, value in {
        "publisher_role_arns": ["arn:aws:iam::*:role/panasa-*-trust-publisher"],
        "trust_signer_role_arns": ["arn:aws:iam::*:role/customer-trust-signer"],
        "key_admin_role_arns": ["arn:aws:iam::*:role/customer-key-admin"],
    }.items():
        text = text.replace("${" + key + "}", json.dumps(value))
    assert "${" not in text
    return json.loads(text)


def test_the_scp_keeps_ssm_writers_and_trust_signers_apart() -> None:
    statements = {s["Sid"]: s for s in _scp()["Statement"]}
    assert all(s["Effect"] == "Deny" for s in statements.values())
    write = statements["OnlyThePublisherWritesTrustParameters"]
    assert "ssm:PutParameter" in write["Action"]
    assert write["Resource"].endswith(":parameter/panasa/*/operator-assertion-trust")
    assert write["Condition"]["ArnNotLike"]["aws:PrincipalArn"] == [
        "arn:aws:iam::*:role/panasa-*-trust-publisher"
    ]
    sign = statements["OnlyTheTrustSignerSignsTrustDocuments"]
    assert sign["Action"] == "kms:Sign"
    assert sign["Condition"]["StringEquals"] == {"aws:ResourceTag/panasa:purpose": "trust_document"}
    assert sign["Condition"]["ArnNotLike"]["aws:PrincipalArn"] == [
        "arn:aws:iam::*:role/customer-trust-signer"
    ]
    guard = statements["TrustSigningKeysKeepTheirPolicyAndTags"]
    assert {"kms:PutKeyPolicy", "kms:UntagResource", "kms:CreateGrant"} <= set(guard["Action"])
