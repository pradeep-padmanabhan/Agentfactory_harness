"""The PV-K1 acceptance package (``deploy/aws/k1_signing/pv_k1``): configuration validation
before any AWS call, and the reviewer's offline report verification. The run itself is
exercised against an emulated account; acceptance needs the real one (``test_pv_k1_live``)."""

import copy
import json
from pathlib import Path
from typing import Any

import pytest

from panasa_providers_aws.pv_k1 import (
    REQUIRED_CHECKS,
    report_digest,
    run,
    validate_config,
    verify_report,
)
from tests.test_kms_bound_signing import ACCOUNT, REGION, TENANT, FakeKms
from tests.test_pv_k1 import ADMIN, FACTORY, READER, SIGNER, AccountKms, render

PACKAGE = Path(__file__).resolve().parents[3] / "deploy" / "aws" / "k1_signing" / "pv_k1"
TRUST_SIGNER = f"arn:aws:iam::{ACCOUNT}:role/customer-trust-signer"


def example() -> dict[str, Any]:
    data: dict[str, Any] = json.loads(
        (PACKAGE / "pv_k1_config.example.json").read_text(encoding="utf-8")
    )
    return data


class Account:
    """An emulated customer account with the three K-1 key kinds, correctly configured."""

    def __init__(self) -> None:
        self.kms = FakeKms()
        self.entries: list[dict[str, Any]] = []
        for key_id, purpose, spec, algorithm, signer, policy in (
            ("chk-a", "revocation_checkpoint", "ECC_NIST_P256", "ECDSA_P256_SHA256", SIGNER,
             render()),
            ("oa-a", "operator_assertion", "ECC_NIST_EDWARDS25519", "ED25519", FACTORY,
             render(FACTORY, "ED25519_SHA_512", "RAW")),
            ("td-a", "trust_document", "ECC_NIST_P256", "ECDSA_P256_SHA256", TRUST_SIGNER,
             render(TRUST_SIGNER)),
        ):  # fmt: skip
            arn = self.kms.create(
                spec,
                _tags={
                    "panasa:purpose": purpose,
                    "panasa:tenant": TENANT,
                    "panasa:environment": "production",
                    "panasa:key-id": key_id,
                },
                _policy=policy,
                _signer=signer,
            )
            self.entries.append(
                {
                    "binding": {
                        "key_id": key_id,
                        "key_arn": arn,
                        "purpose": purpose,
                        "tenant_id": TENANT,
                        "environment": "production",
                        "algorithm": algorithm,
                    },
                    "signer_role_arn": signer,
                    "signer_profile": signer,
                    "unauthorised_profile": ADMIN,
                }
            )

    def config(self) -> dict[str, Any]:
        return {
            "account_id": ACCOUNT,
            "region": REGION,
            "live_sign": True,
            "reader_profile": READER,
            "keys": copy.deepcopy(self.entries),
        }

    def client(self, profile: str | None) -> AccountKms:
        return AccountKms(profile or READER, self.kms)


@pytest.fixture
def account() -> Account:
    return Account()


# --- configuration ---------------------------------------------------------------------


def test_the_shipped_example_configuration_is_valid() -> None:
    assert validate_config(example()) == []


@pytest.mark.parametrize(
    ("mutate", "problem"),
    [
        (lambda c: c.update(live_sign=False), "live_sign_must_be_true_for_acceptance"),
        (lambda c: c.update(account_id="12345"), "account_id"),
        (lambda c: c.update(region="EU"), "region"),
        (lambda c: c.update(keys=[]), "keys"),
        (lambda c: c["keys"][0]["binding"].update(algorithm="ED25519"), "algorithm_not_allowed"),
        (lambda c: c["keys"][1]["binding"].update(algorithm="ECDSA_P256_SHA256"), "algorithm_not"),
        (lambda c: c["keys"][0]["binding"].update(purpose="nonsense"), "binding_values"),
        (
            lambda c: c["keys"][0]["binding"].update(
                key_arn="arn:aws:kms:eu-west-2:999999999999:key/11111111-2222-3333-4444-555555555555"
            ),
            "key_arn",
        ),
        (
            lambda c: c["keys"][0]["binding"].update(
                key_arn="arn:aws:kms:eu-west-2:111122223333:alias/checkpoints"
            ),
            "key_arn",
        ),
        (lambda c: c["keys"][1]["binding"].update(key_id="chk-tenant-a-production"), "key_id"),
        (lambda c: c["keys"][0].update(signer_role_arn="customer-approval-system"), "signer_role"),
        (lambda c: c["keys"][0].update(unauthorised_profile="pv-k1-approval-signer"), "distinct"),
        (lambda c: c["keys"][0].update(signer_profile="pv-k1-reader"), "distinct"),
        (lambda c: c["keys"][0].pop("unauthorised_profile"), "profiles_missing"),
    ],
)
def test_an_unacceptable_configuration_is_refused_before_any_aws_call(
    mutate: Any, problem: str
) -> None:
    config = example()
    mutate(config)
    assert any(problem in p for p in validate_config(config)), validate_config(config)


# --- report verification (offline, by the reviewer) --------------------------------------


def test_a_complete_passing_report_is_accepted_and_digested(account: Account) -> None:
    config = account.config()
    assert validate_config(config) == []
    report = run(config, account.client)
    assert report["passed"]
    assert verify_report(report, config) == []
    for key in report["keys"]:
        assert {c["name"] for c in key["checks"]} >= set(REQUIRED_CHECKS)
    digest = report_digest(report)
    assert len(digest) == 64 and digest == report_digest(json.loads(json.dumps(report)))


@pytest.mark.parametrize(
    ("tamper", "reason"),
    [
        (lambda r: r["keys"].pop(), "missing_from_report"),
        (lambda r: r["keys"].append(copy.deepcopy(r["keys"][0])), "duplicate"),
        (lambda r: r.update(account_id="999999999999"), "another_account_or_region"),
        (lambda r: r.update(validation="PV-K2"), "not_a_pv_k1_report"),
        (lambda r: r["keys"][0]["checks"].pop(), ":missing"),  # the live signature, removed
        (lambda r: r["keys"][0]["checks"][0].update(passed=False), ":failed"),
        (lambda r: r["keys"][0].update(algorithm="ED25519"), "algorithm_differs"),
        (lambda r: r["keys"][0].update(tenant_id="tenant-other"), "tenant_id_differs"),
        (lambda r: r.update(passed=False), "report_not_passed"),
    ],
)
def test_an_incomplete_failed_or_altered_report_is_refused(
    account: Account, tamper: Any, reason: str
) -> None:
    config = account.config()
    report = run(config, account.client)
    tamper(report)
    reasons = verify_report(report, config)
    assert any(reason in r for r in reasons), reasons


def test_a_report_from_a_weak_account_is_refused(account: Account) -> None:
    """A key whose policy lets anyone sign: the run reports it and the reviewer refuses it."""
    arn = account.entries[0]["binding"]["key_arn"]
    weak = render()
    weak["Statement"] = [
        s for s in weak["Statement"] if s["Sid"] != "DenySignToEveryOtherPrincipal"
    ]
    account.kms.keys[arn]["meta"]["_policy"] = weak
    config = account.config()
    reasons = verify_report(run(config, account.client), config)
    assert "chk-a:sign_denied_to_every_other_principal:failed" in reasons
    assert "report_not_passed" in reasons


def test_a_run_without_live_signatures_cannot_be_accepted(account: Account) -> None:
    config = account.config()
    config["live_sign"] = False
    report = run(config, account.client)
    reasons = verify_report(report, config)
    assert {f"{k}:live_signature_verifies:missing" for k in ("chk-a", "oa-a", "td-a")} <= set(
        reasons
    )


def test_the_package_documents_every_required_check() -> None:
    readme = (PACKAGE / "README.md").read_text(encoding="utf-8")
    missing = [name for name in REQUIRED_CHECKS if f"`{name}`" not in readme]
    assert missing == []
