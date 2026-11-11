"""PV-K1 tooling (``pv_k1``) and the K-1 key policy (``deploy/aws/k1_signing``), tested
WITHOUT an AWS account: the policy template is rendered and analysed statically, and the
validator runs against an emulated KMS. PV-K1 itself stays OPEN until it passes in the
target account."""

import copy
import json
import re
from pathlib import Path
from typing import Any

import pytest
from panasa_runtime_core.config import SignatureAlgorithm

from panasa_providers_aws.kms_bound_signing import KeyBinding, Purpose
from panasa_providers_aws.pv_k1 import analyze_key_policy, run, validate_key
from tests.test_kms_bound_signing import ACCOUNT, PROD, REGION, TENANT, ClientError, FakeKms

TEMPLATE = (
    Path(__file__).resolve().parents[3]
    / "deploy"
    / "aws"
    / "k1_signing"
    / "policies"
    / "signing_key_policy.json.tpl"
)
SIGNER = f"arn:aws:iam::{ACCOUNT}:role/customer-approval-system"
FACTORY = f"arn:aws:iam::{ACCOUNT}:role/panasa-factory-task"
ADMIN = f"arn:aws:iam::{ACCOUNT}:role/customer-key-admin"
READER = f"arn:aws:iam::{ACCOUNT}:role/panasa-trust-publisher"


def render(signer: str = SIGNER, algorithm: str = "ECDSA_SHA_256", mt: str = "DIGEST") -> Any:
    """Terraform ``templatefile`` substitution for the variables the template uses."""
    values = {
        "account_id": ACCOUNT,
        "signer_role_arn": signer,
        "signing_algorithm": algorithm,
        "message_type": mt,
        "key_admin_role_arns": json.dumps([ADMIN]),
        "public_key_reader_arns": json.dumps([READER]),
    }
    text = re.sub(r"\$\{(\w+)\}", lambda m: values[m.group(1)], TEMPLATE.read_text("utf-8"))
    return json.loads(text)


def analyse(policy: Any, signer: str = SIGNER, **kw: Any) -> dict[str, bool]:
    params = {"signing_algorithm": "ECDSA_SHA_256", "message_type": "DIGEST", **kw}
    checks = analyze_key_policy(policy, signer_role_arn=signer, account_id=ACCOUNT, **params)
    return {c.name: c.passed for c in checks}


def test_the_k1_key_policy_is_default_deny_for_signing() -> None:
    assert all(analyse(render()).values()), analyse(render())
    ed = render(FACTORY, "ED25519_SHA_512", "RAW")
    result = analyse(ed, FACTORY, signing_algorithm="ED25519_SHA_512", message_type="RAW")
    assert all(result.values()), result


def test_the_policy_never_lets_the_factory_sign_an_approval_key() -> None:
    result = analyse(render(), FACTORY)  # judged as if the Factory were the bound signer
    assert not result["signer_allowed_to_sign"]
    assert not result["sign_denied_to_every_other_principal"]


@pytest.mark.parametrize(
    ("mutation", "failed"),
    [
        ("drop:DenySignToEveryOtherPrincipal", "sign_denied_to_every_other_principal"),
        ("drop:DenyAnyOtherSigningAlgorithm", "signing_algorithm_pinned"),
        ("drop:DenyAnyOtherMessageType", "message_type_pinned"),
        ("drop:DenyOtherAccounts", "other_accounts_denied"),
        ("wildcard_allow", "no_wildcard_principal_allow"),
        ("second_signer", "no_other_principal_allowed_to_sign"),
        ("admin_can_sign", "no_other_principal_allowed_to_sign"),
    ],
)
def test_weakened_policies_are_detected(mutation: str, failed: str) -> None:
    policy = copy.deepcopy(render())
    statements = policy["Statement"]
    if mutation.startswith("drop:"):
        policy["Statement"] = [s for s in statements if s["Sid"] != mutation[5:]]
    elif mutation == "wildcard_allow":
        statements.append(
            {"Effect": "Allow", "Principal": "*", "Action": "kms:GetPublicKey", "Resource": "*"}
        )
    elif mutation == "second_signer":
        statements.append(
            {"Effect": "Allow", "Principal": {"AWS": [FACTORY]}, "Action": "kms:Sign"}
        )
    else:
        statements[0]["Action"].append("kms:Sign")
    assert analyse(policy)[failed] is False


# --- the validator against an emulated account ------------------------------------------


class AccountKms:
    """KMS seen by one principal (the same keys, another caller): tags, key policies and
    DryRun behaviour."""

    def __init__(self, principal: str, shared: FakeKms) -> None:
        self._shared = shared
        self._principal = principal

    def list_resource_tags(self, KeyId: str) -> dict[str, Any]:  # noqa: N803
        tags = self._shared.keys[KeyId]["meta"].get("_tags", {})
        return {"Tags": [{"TagKey": k, "TagValue": v} for k, v in tags.items()]}

    def get_key_policy(self, KeyId: str, PolicyName: str) -> dict[str, Any]:  # noqa: N803
        return {"Policy": json.dumps(self._shared.keys[KeyId]["meta"]["_policy"])}

    def describe_key(self, KeyId: str) -> dict[str, Any]:  # noqa: N803
        answer = self._shared.describe_key(KeyId)
        for private in ("_tags", "_policy", "_signer"):
            answer["KeyMetadata"].pop(private, None)
        return answer

    def get_public_key(self, KeyId: str) -> dict[str, Any]:  # noqa: N803
        return self._shared.get_public_key(KeyId)

    def sign(self, **kwargs: Any) -> dict[str, Any]:
        if self._shared.keys[kwargs["KeyId"]]["meta"]["_signer"] != self._principal:
            raise ClientError("AccessDeniedException")
        if kwargs.pop("DryRun", False):
            raise ClientError("DryRunOperationException")
        return self._shared.sign(**kwargs)


def account(spec: str = "ECC_NIST_P256", **extra: Any) -> tuple[FakeKms, str, KeyBinding]:
    shared = FakeKms()
    algorithm = (
        SignatureAlgorithm.ED25519
        if spec == "ECC_NIST_EDWARDS25519"
        else SignatureAlgorithm.ECDSA_P256_SHA256
    )
    purpose = (
        Purpose.OPERATOR_ASSERTION
        if algorithm is SignatureAlgorithm.ED25519
        else (Purpose.CHECKPOINT)
    )
    signer = FACTORY if purpose is Purpose.OPERATOR_ASSERTION else SIGNER
    policy = (
        render(FACTORY, "ED25519_SHA_512", "RAW")
        if algorithm is SignatureAlgorithm.ED25519
        else render()
    )
    meta = {
        "_tags": {
            "panasa:purpose": purpose.value,
            "panasa:tenant": TENANT,
            "panasa:environment": "production",
            "panasa:key-id": "pv-key",
        },
        "_policy": policy,
        "_signer": signer,
        **extra,
    }
    arn = shared.create(spec, **meta)
    binding = KeyBinding("pv-key", arn, purpose, TENANT, PROD, algorithm)
    return shared, signer, binding


def checks(report: dict[str, Any]) -> dict[str, bool]:
    return {c["name"]: c["passed"] for c in report["checks"]}


@pytest.mark.parametrize("spec", ["ECC_NIST_P256", "ECC_NIST_EDWARDS25519"])
def test_a_correct_key_passes_every_pv_k1_check(spec: str) -> None:
    shared, signer, binding = account(spec)
    report = validate_key(
        AccountKms(READER, shared),
        binding,
        account_id=ACCOUNT,
        region=REGION,
        signer_role_arn=signer,
        signer_kms=AccountKms(signer, shared),
        unauthorised_kms=AccountKms(ADMIN, shared),
        live_sign=True,
    )
    assert report["passed"], [c for c in report["checks"] if not c["passed"]]
    assert "live_signature_verifies" in checks(report)
    assert "PRIVATE" not in json.dumps(report)


def test_pv_k1_reports_a_wrongly_tagged_permissive_key_as_failed() -> None:
    shared, signer, binding = account()
    shared.keys[binding.key_arn]["meta"]["_tags"]["panasa:tenant"] = "tenant-other"
    weak = render()
    weak["Statement"] = [
        s for s in weak["Statement"] if s["Sid"] != "DenySignToEveryOtherPrincipal"
    ]
    shared.keys[binding.key_arn]["meta"]["_policy"] = weak
    shared.keys[binding.key_arn]["meta"]["_signer"] = ADMIN  # in practice: anyone can sign
    report = validate_key(
        AccountKms(READER, shared),
        binding,
        account_id=ACCOUNT,
        region=REGION,
        signer_role_arn=signer,
        signer_kms=AccountKms(signer, shared),
        unauthorised_kms=AccountKms(ADMIN, shared),
    )
    result = checks(report)
    assert not report["passed"]
    assert result["binding_tags"] is False
    assert result["sign_denied_to_every_other_principal"] is False
    assert result["signer_dry_run_permitted"] is False
    assert result["unauthorised_principal_denied"] is False


def test_pv_k1_records_an_emulator_that_double_hashes_digests() -> None:
    """The live signature check is what proves real ``MessageType=DIGEST`` semantics."""

    class DoubleHash(AccountKms):
        def sign(self, **kwargs: Any) -> dict[str, Any]:
            import hashlib

            if kwargs.get("MessageType") == "DIGEST" and not kwargs.get("DryRun"):
                kwargs = {**kwargs, "Message": hashlib.sha256(kwargs["Message"]).digest()}
            return super().sign(**kwargs)

    shared, signer, binding = account()
    report = validate_key(
        AccountKms(READER, shared),
        binding,
        account_id=ACCOUNT,
        region=REGION,
        signer_role_arn=signer,
        signer_kms=DoubleHash(signer, shared),
        live_sign=True,
    )
    assert checks(report)["live_signature_verifies"] is False


def test_pv_k1_run_builds_one_report_for_all_keys() -> None:
    shared, signer, binding = account()
    config = {
        "account_id": ACCOUNT,
        "region": REGION,
        "live_sign": False,
        "keys": [
            {
                "binding": {
                    "key_id": binding.key_id,
                    "key_arn": binding.key_arn,
                    "purpose": binding.purpose.value,
                    "tenant_id": TENANT,
                    "environment": "production",
                    "algorithm": binding.algorithm.value,
                },
                "signer_role_arn": signer,
                "signer_profile": "signer",
                "unauthorised_profile": "other",
            }
        ],
    }
    principals = {None: READER, "signer": signer, "other": ADMIN}
    report = run(config, lambda profile: AccountKms(principals[profile], shared))
    assert report["validation"] == "PV-K1" and report["passed"]
    assert len(report["keys"]) == 1
