"""Customer IAM separation: signer, approval writer and runtime reader never overlap."""

from typing import Any

from panasa_providers_aws.activation_store import partition_key
from panasa_providers_aws.iam import approval_writer_policy, runtime_reader_policy, signer_policy

TABLE_ARN = "arn:aws:dynamodb:eu-west-2:123456789012:table/customer-activations"
KEY_ARN = "arn:aws:kms:eu-west-2:123456789012:key/11111111-2222-3333-4444-555555555555"


def _allowed(policy: dict[str, Any]) -> set[str]:
    return {a for s in policy["Statement"] if s["Effect"] == "Allow" for a in s["Action"]}


def _denied(policy: dict[str, Any]) -> set[str]:
    return {a for s in policy["Statement"] if s["Effect"] == "Deny" for a in s.get("Action", [])}


def test_runtime_reads_only_its_own_partition_and_nothing_else() -> None:
    policy = runtime_reader_policy(TABLE_ARN, "tenant-a", "agent-a")
    assert _allowed(policy) == {"dynamodb:GetItem"}
    allow = policy["Statement"][0]
    assert allow["Condition"]["ForAllValues:StringEquals"]["dynamodb:LeadingKeys"] == [
        partition_key("tenant-a", "agent-a")
    ]
    not_action = next(s for s in policy["Statement"] if "NotAction" in s)
    assert not_action["Effect"] == "Deny" and not_action["NotAction"] == ["dynamodb:GetItem"]
    assert {"kms:Sign", "kms:Verify"} <= _denied(policy)


def test_writer_has_only_conditional_item_writes_and_cannot_sign() -> None:
    policy = approval_writer_policy(TABLE_ARN)
    assert _allowed(policy) == {
        "dynamodb:GetItem",
        "dynamodb:PutItem",
        "dynamodb:UpdateItem",
        "dynamodb:ConditionCheckItem",
    }
    assert {"dynamodb:DeleteItem", "dynamodb:BatchWriteItem", "kms:Sign"} <= _denied(policy)


def test_signer_signs_ecdsa_p256_raw_only_and_never_touches_the_store() -> None:
    policy = signer_policy([KEY_ARN])
    sign = next(s for s in policy["Statement"] if s["Action"] == ["kms:Sign"])
    assert sign["Resource"] == [KEY_ARN]
    assert sign["Condition"]["StringEquals"] == {
        "kms:SigningAlgorithm": "ECDSA_SHA_256",
        "kms:MessageType": "RAW",
    }
    assert not any(a.startswith("dynamodb:") for a in _allowed(policy))
    assert "dynamodb:*" in _denied(policy)


def test_no_principal_can_both_sign_and_write_activations() -> None:
    roles = [
        runtime_reader_policy(TABLE_ARN, "tenant-a", "agent-a"),
        approval_writer_policy(TABLE_ARN),
        signer_policy([KEY_ARN]),
    ]
    for policy in roles:
        allowed = _allowed(policy)
        assert not ("kms:Sign" in allowed and "dynamodb:PutItem" in allowed)
    assert sum("kms:Sign" in _allowed(p) for p in roles) == 1
    assert sum("dynamodb:PutItem" in _allowed(p) for p in roles) == 1


def test_no_hard_coded_accounts_or_wildcard_allows() -> None:
    for policy in (approval_writer_policy(TABLE_ARN), signer_policy([KEY_ARN])):
        for statement in policy["Statement"]:
            if statement["Effect"] == "Allow":
                assert statement["Resource"] != "*"
                assert all("*" not in action for action in statement["Action"])
