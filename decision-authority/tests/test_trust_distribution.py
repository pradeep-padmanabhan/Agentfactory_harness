"""D16-C D-1: K-2 trust distribution, locally. The publisher and the workload fetcher
(``trust_distribution``, NOT wired into the service) against an in-memory parameter store with
SSM's semantics (overwrite, version history, outages), and static checks of the IaC policies
(``deploy/aws/k2_trust``). Nothing is deployed."""

import ast
import json
import re
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519

import panasa_decision_authority
from panasa_decision_authority.trust_distribution import (
    PublishedKey,
    PublishRefusedError,
    TrustFetcher,
    publish,
)
from panasa_decision_authority.trust_v2 import (
    MAX_STALENESS,
    POLL_INTERVAL,
    UNKNOWN_KID_REFRESH_INTERVAL,
    TrustUnavailableError,
)

ISSUER = "panasa-factory:k2-dist"
NAME = "/panasa/dev-k2/operator-assertion-trust"
T0 = datetime(2026, 11, 10, 12, 0, tzinfo=UTC)
IAC = Path(__file__).resolve().parents[2] / "deploy" / "aws" / "k2_trust"


class FakeSSM:
    """SSM Parameter Store semantics: every put is a new version; history is kept and an old
    value can be written back (what a careless restore would do); the store can go down."""

    def __init__(self) -> None:
        self.values: list[str] = []
        self.down = False

    def get(self, name: str) -> str:
        if self.down:
            raise ConnectionError("ssm unavailable")
        if name != NAME or not self.values:
            raise KeyError("ParameterNotFound")
        return self.values[-1]

    def put(self, name: str, value: str) -> int:
        assert name == NAME
        self.values.append(value)
        return len(self.values)

    def history(self, name: str) -> list[str]:
        if self.down:
            raise ConnectionError("ssm unavailable")
        return list(self.values)

    def restore(self, ssm_version: int) -> None:
        self.values.append(self.values[ssm_version - 1])


class ReadOnly:
    """The workload's view: the IaC grants ssm:GetParameter only and denies every write."""

    def __init__(self, inner: FakeSSM) -> None:
        self.inner = inner

    def get(self, name: str) -> str:
        return self.inner.get(name)

    def put(self, name: str, value: str) -> int:
        raise PermissionError("AccessDenied: explicit deny ssm:PutParameter")

    def history(self, name: str) -> list[str]:
        raise PermissionError("AccessDenied: ssm:GetParameterHistory not granted")


def _pem(key: Any) -> str:
    return key.public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    ).decode("ascii")


def _key(kid: str, private: Any | None = None) -> tuple[ed25519.Ed25519PrivateKey, PublishedKey]:
    signing = private or ed25519.Ed25519PrivateKey.generate()
    return signing, PublishedKey(
        kid, _pem(signing.public_key()), T0 - timedelta(days=1), T0 + timedelta(days=60)
    )


def test_publishing_is_monotonic_and_workloads_read_it(tmp_path: Path) -> None:
    ssm = FakeSSM()
    _, old = _key("k-old")
    assert publish(ssm, NAME, issuer=ISSUER, keys={"k-old": old}, now=T0) == 1
    assert publish(ssm, NAME, issuer=ISSUER, keys={"k-old": old}, now=T0) == 2
    fetcher = TrustFetcher(ReadOnly(ssm), NAME, ISSUER)
    fetcher.start(T0)
    assert fetcher.cache.version == 2 and fetcher.key("k-old", T0) is not None


def test_an_ssm_history_rollback_is_refused_by_the_reader() -> None:
    ssm = FakeSSM()
    _, old = _key("k-old")
    _, new = _key("k-new")
    publish(ssm, NAME, issuer=ISSUER, keys={"k-old": old}, now=T0)  # ssm v1, doc v1
    publish(ssm, NAME, issuer=ISSUER, keys={"k-new": new}, now=T0)  # ssm v2, doc v2 (old retired)
    fetcher = TrustFetcher(ReadOnly(ssm), NAME, ISSUER)
    fetcher.start(T0)
    ssm.restore(1)  # ssm v3 holds doc v1 again: a NEWER parameter version, an OLDER document
    offer = fetcher.refresh(T0 + POLL_INTERVAL)
    assert offer is not None and (offer.accepted, offer.reason) == (False, "version_rollback")
    assert fetcher.alerts == ["version_rollback"]
    assert fetcher.key("k-old", T0 + POLL_INTERVAL) is None  # the retired key stays retired
    # the publisher continues above the highest signed version EVER published (history)
    assert publish(ssm, NAME, issuer=ISSUER, keys={"k-new": new}, now=T0) == 3
    offer = fetcher.refresh(T0 + 2 * POLL_INTERVAL)
    assert offer is not None and offer.accepted and fetcher.cache.version == 3


def test_a_publisher_race_is_refused() -> None:
    ssm = FakeSSM()
    _, old = _key("k-old")
    publish(ssm, NAME, issuer=ISSUER, keys={"k-old": old}, now=T0)
    publish(ssm, NAME, issuer=ISSUER, keys={"k-old": old}, now=T0)  # someone else moved it
    with pytest.raises(PublishRefusedError, match="store_moved_since_read"):
        publish(ssm, NAME, issuer=ISSUER, keys={"k-old": old}, now=T0, expected_previous=1)


def test_start_fails_closed_without_a_usable_document() -> None:
    ssm = FakeSSM()
    with pytest.raises(TrustUnavailableError, match="no_trust_document"):
        TrustFetcher(ReadOnly(ssm), NAME, ISSUER).start(T0)  # parameter missing
    ssm.put(NAME, json.dumps({"format": "panasa.operator-assertion-trust.v2", "placeholder": True}))
    with pytest.raises(TrustUnavailableError):  # the Terraform placeholder is not a document
        TrustFetcher(ReadOnly(ssm), NAME, ISSUER).start(T0)
    ssm.down = True
    with pytest.raises(TrustUnavailableError):
        TrustFetcher(ReadOnly(ssm), NAME, ISSUER).start(T0)


def test_cache_expiry_fails_closed_and_recovers() -> None:
    ssm = FakeSSM()
    _, old = _key("k-old")
    publish(ssm, NAME, issuer=ISSUER, keys={"k-old": old}, now=T0)
    fetcher = TrustFetcher(ReadOnly(ssm), NAME, ISSUER)
    fetcher.start(T0)
    ssm.down = True
    assert fetcher.refresh(T0 + MAX_STALENESS) is None  # the outage is absorbed
    assert fetcher.key("k-old", T0 + MAX_STALENESS) is not None
    with pytest.raises(TrustUnavailableError, match="document_stale"):
        fetcher.key("k-old", T0 + MAX_STALENESS + timedelta(seconds=1))
    ssm.down = False
    later = T0 + MAX_STALENESS + timedelta(minutes=1)
    fetcher.poll(later)
    assert fetcher.key("k-old", later) is not None


def test_rotation_never_refuses_a_valid_key_and_retires_the_old_one() -> None:
    ssm = FakeSSM()
    _, old = _key("k-old")
    _, new = _key("k-new")
    fetcher = TrustFetcher(ReadOnly(ssm), NAME, ISSUER)
    publish(ssm, NAME, issuer=ISSUER, keys={"k-old": old}, now=T0)
    fetcher.start(T0)
    step = T0
    # 1. publish old + new; every workload has it after one poll
    publish(ssm, NAME, issuer=ISSUER, keys={"k-old": old, "k-new": new}, now=step)
    step += POLL_INTERVAL
    fetcher.poll(step)
    assert fetcher.key("k-old", step) is not None and fetcher.key("k-new", step) is not None
    # 2. the Factory switches its signer (old assertions expire); 3. publish new only
    publish(ssm, NAME, issuer=ISSUER, keys={"k-new": new}, now=step)
    step += POLL_INTERVAL
    fetcher.poll(step)
    assert fetcher.key("k-new", step) is not None
    assert fetcher.key("k-old", step + UNKNOWN_KID_REFRESH_INTERVAL) is None


def test_an_unknown_kid_triggers_one_rate_limited_refresh() -> None:
    ssm = FakeSSM()
    _, old = _key("k-old")
    _, new = _key("k-new")
    publish(ssm, NAME, issuer=ISSUER, keys={"k-old": old}, now=T0)
    fetcher = TrustFetcher(ReadOnly(ssm), NAME, ISSUER)
    fetcher.start(T0)
    publish(ssm, NAME, issuer=ISSUER, keys={"k-old": old, "k-new": new}, now=T0)
    assert fetcher.key("k-new", T0 + timedelta(seconds=1)) is not None  # refreshed once
    assert fetcher.key("k-ghost", T0 + timedelta(seconds=2)) is None
    gets = {"n": 0}
    original = ssm.get

    def counted(name: str) -> str:
        gets["n"] += 1
        return original(name)

    ssm.get = counted  # type: ignore[method-assign]
    for i in range(20):  # a flood of unknown kids within the interval
        fetcher.key(f"k-ghost-{i}", T0 + timedelta(seconds=3))
    assert gets["n"] == 0


def test_compromise_removes_the_key_at_the_next_refresh() -> None:
    """Converging revocation through the document; the immediate one is K-2a (the
    ``operator_signing_keys`` registry in the decision transaction, already implemented)."""
    ssm = FakeSSM()
    _, old = _key("k-old")
    _, new = _key("k-new")
    publish(ssm, NAME, issuer=ISSUER, keys={"k-old": old, "k-new": new}, now=T0)
    fetcher = TrustFetcher(ReadOnly(ssm), NAME, ISSUER)
    fetcher.start(T0)
    publish(ssm, NAME, issuer=ISSUER, keys={"k-new": new}, now=T0)  # k-old compromised
    fetcher.refresh(T0 + timedelta(seconds=5))
    assert fetcher.key("k-old", T0 + timedelta(seconds=30)) is None
    assert fetcher.key("k-new", T0 + timedelta(seconds=30)) is not None


def test_the_publisher_refuses_private_or_foreign_keys() -> None:
    ssm = FakeSSM()
    signing, good = _key("k-good")
    private_pem = signing.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ).decode("ascii")
    leaked = PublishedKey("k-leak", private_pem, good.not_before, good.not_after)
    with pytest.raises(PublishRefusedError, match="private_key_not_allowed"):
        publish(ssm, NAME, issuer=ISSUER, keys={"k-leak": leaked}, now=T0)
    p256 = PublishedKey(
        "k-p256",
        _pem(ec.generate_private_key(ec.SECP256R1()).public_key()),
        good.not_before,
        good.not_after,
    )
    with pytest.raises(PublishRefusedError, match="key_type_does_not_match_algorithm"):
        publish(ssm, NAME, issuer=ISSUER, keys={"k-p256": p256}, now=T0)
    assert ssm.values == []  # nothing was written


def test_workloads_cannot_write_the_parameter() -> None:
    ssm = FakeSSM()
    _, old = _key("k-old")
    with pytest.raises(PermissionError):
        publish(ReadOnly(ssm), NAME, issuer=ISSUER, keys={"k-old": old}, now=T0)


# --- IaC: the policies the module renders ----------------------------------------------


ARN = "arn:aws:ssm:eu-west-2:111122223333:parameter/panasa/dev-k2/operator-assertion-trust"


def _render(name: str, **values: str) -> Any:
    text = (IAC / "policies" / name).read_text(encoding="utf-8")
    for key, value in values.items():
        text = text.replace("${" + key + "}", value)
    assert "${" not in text, name
    return json.loads(text)


def test_workloads_may_only_read_exactly_the_parameter() -> None:
    policy = _render("workload_read.json.tpl", parameter_arn=ARN)
    allows = [s for s in policy["Statement"] if s["Effect"] == "Allow"]
    assert allows == [
        {
            "Sid": "ReadTheTrustDocument",
            "Effect": "Allow",
            "Action": "ssm:GetParameter",
            "Resource": ARN,
        }
    ]
    denied = {a for s in policy["Statement"] if s["Effect"] == "Deny" for a in s["Action"]}
    assert {"ssm:PutParameter", "ssm:DeleteParameter", "kms:Sign"} <= denied


def test_the_publisher_writes_only_the_parameter_and_reads_only_public_keys() -> None:
    key = "arn:aws:kms:eu-west-2:111122223333:key/1234abcd-12ab-34cd-56ef-1234567890ab"
    policy = _render("publisher.json.tpl", parameter_arn=ARN, signing_key_arns=json.dumps([key]))
    resources = {json.dumps(s["Resource"]) for s in policy["Statement"] if s["Effect"] == "Allow"}
    assert resources == {json.dumps(ARN), json.dumps([key])}
    actions = {a for s in policy["Statement"] if s["Effect"] == "Allow" for a in s["Action"]}
    assert actions == {
        "ssm:PutParameter",
        "ssm:GetParameter",
        "ssm:GetParameterHistory",
        "kms:GetPublicKey",
        "kms:DescribeKey",
    }
    assert "kms:Sign" not in actions  # the publisher never signs anything
    denied = {a for s in policy["Statement"] if s["Effect"] == "Deny" for a in s["Action"]}
    assert "kms:Sign" in denied  # K2-D1: an SSM writer can never be a trust signer


def test_only_named_customer_principals_may_assume_the_publisher() -> None:
    principal = "arn:aws:iam::111122223333:role/customer-key-administration"
    policy = _render("publisher_trust.json.tpl", publisher_principal_arns=json.dumps([principal]))
    [statement] = policy["Statement"]
    assert statement["Principal"] == {"AWS": [principal]}
    assert statement["Action"] == "sts:AssumeRole"


def test_the_module_creates_one_parameter_per_deployment_and_forbids_wildcards() -> None:
    main = (IAC / "main.tf").read_text(encoding="utf-8")
    variables = (IAC / "variables.tf").read_text(encoding="utf-8")
    assert main.count('resource "aws_ssm_parameter"') == 1
    assert '"/panasa/${var.deployment}/operator-assertion-trust"' in main
    assert "ignore_changes = [value]" in main  # the publisher owns the value
    assert len(re.findall(r'!strcontains\(a, "\*"\)', variables)) == 2


def test_trust_distribution_is_not_wired_into_the_service() -> None:
    package = Path(panasa_decision_authority.__file__).parent
    for module in package.glob("*.py"):
        if module.name in (
            "trust_distribution.py",
            "trust_v2.py",
            "trust_signed.py",
            "trust_floor.py",
            "trust_updater_local.py",  # K2-E1 local job; nothing imports it (test_trust_floor)
        ):
            continue
        tree = ast.parse(module.read_text(encoding="utf-8"))
        imported = {n.module or "" for n in ast.walk(tree) if isinstance(n, ast.ImportFrom)}
        assert not any(
            m.endswith(("trust_distribution", "trust_v2", "trust_signed")) for m in imported
        ), module.name
