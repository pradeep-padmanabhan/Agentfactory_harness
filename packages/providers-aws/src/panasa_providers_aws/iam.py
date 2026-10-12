"""Customer IAM policies for the activation flow (Phase 4A.5-1).

Three separate principals, none able to do another's job:

- ``signer`` (approval system): ``kms:Sign`` with ``ECDSA_SHA_256`` / ``RAW`` on the
  activation keys and ``kms:GetPublicKey`` (anchor export); denied every DynamoDB action.
- ``approval_writer`` (approval system): ``GetItem``, ``PutItem``, ``UpdateItem`` and
  ``ConditionCheckItem`` on the activation table (the item permissions
  ``TransactWriteItems`` needs); denied deletes, batch writes, PartiQL, table changes and
  ``kms:Sign``.
- ``runtime_reader`` (one agent's ECS task role): ``GetItem`` only, only on its own
  partition (``dynamodb:LeadingKeys``); denied every other action on the table and every
  KMS signing/verification action.

The documents are rendered from customer-provided ARNs; nothing is hard-coded (R4). They
are templates for the customer's deployment (Terraform/CloudFormation) and are validated by
tests so a later edit cannot silently merge the roles.
"""

from typing import Any, Final

from panasa_providers_aws.activation_store import partition_key

POLICY_VERSION: Final = "2012-10-17"
TRANSACTION_ITEM_ACTIONS: Final = (
    "dynamodb:GetItem",
    "dynamodb:PutItem",
    "dynamodb:UpdateItem",
    "dynamodb:ConditionCheckItem",
)


def runtime_reader_policy(table_arn: str, tenant_id: str, agent_id: str) -> dict[str, Any]:
    return {
        "Version": POLICY_VERSION,
        "Statement": [
            {
                "Sid": "ReadOwnActivationsOnly",
                "Effect": "Allow",
                "Action": ["dynamodb:GetItem"],
                "Resource": table_arn,
                "Condition": {
                    "ForAllValues:StringEquals": {
                        "dynamodb:LeadingKeys": [partition_key(tenant_id, agent_id)]
                    }
                },
            },
            {
                "Sid": "NothingElseOnTheActivationTable",
                "Effect": "Deny",
                "NotAction": ["dynamodb:GetItem"],
                "Resource": table_arn,
            },
            {
                "Sid": "RuntimeNeverSignsOrCallsKmsForActivations",
                "Effect": "Deny",
                "Action": ["kms:Sign", "kms:Verify", "kms:GetPublicKey"],
                "Resource": "*",
            },
        ],
    }


def approval_writer_policy(table_arn: str) -> dict[str, Any]:
    return {
        "Version": POLICY_VERSION,
        "Statement": [
            {
                "Sid": "ConditionalActivationWrites",
                "Effect": "Allow",
                "Action": list(TRANSACTION_ITEM_ACTIONS),
                "Resource": table_arn,
            },
            {
                "Sid": "NoDestructiveOrUnconditionalPaths",
                "Effect": "Deny",
                "Action": [
                    "dynamodb:DeleteItem",
                    "dynamodb:BatchWriteItem",
                    "dynamodb:PartiQLDelete",
                    "dynamodb:PartiQLInsert",
                    "dynamodb:PartiQLUpdate",
                    "dynamodb:DeleteTable",
                    "dynamodb:UpdateTable",
                    "dynamodb:RestoreTableFromBackup",
                    "dynamodb:RestoreTableToPointInTime",
                ],
                "Resource": table_arn,
            },
            {
                "Sid": "WriterNeverSigns",
                "Effect": "Deny",
                "Action": ["kms:Sign"],
                "Resource": "*",
            },
        ],
    }


def signer_policy(signing_key_arns: list[str]) -> dict[str, Any]:
    if not signing_key_arns:
        raise ValueError("at least one signing key ARN is required")
    return {
        "Version": POLICY_VERSION,
        "Statement": [
            {
                "Sid": "SignActivationsEcdsaP256Only",
                "Effect": "Allow",
                "Action": ["kms:Sign"],
                "Resource": list(signing_key_arns),
                "Condition": {
                    "StringEquals": {
                        "kms:SigningAlgorithm": "ECDSA_SHA_256",
                        "kms:MessageType": "RAW",
                    }
                },
            },
            {
                "Sid": "ExportPublicKeysForTrustAnchors",
                "Effect": "Allow",
                "Action": ["kms:GetPublicKey", "kms:DescribeKey"],
                "Resource": list(signing_key_arns),
            },
            {
                "Sid": "SignerNeverTouchesTheActivationStore",
                "Effect": "Deny",
                "Action": ["dynamodb:*"],
                "Resource": "*",
            },
        ],
    }
