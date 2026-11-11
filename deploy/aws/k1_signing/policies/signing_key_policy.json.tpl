{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "KeyAdministrationWithoutSigning",
      "Effect": "Allow",
      "Principal": {"AWS": ${key_admin_role_arns}},
      "Action": [
        "kms:DescribeKey",
        "kms:GetKeyPolicy",
        "kms:GetPublicKey",
        "kms:ListResourceTags",
        "kms:PutKeyPolicy",
        "kms:TagResource",
        "kms:UntagResource",
        "kms:EnableKey",
        "kms:DisableKey",
        "kms:ScheduleKeyDeletion",
        "kms:CancelKeyDeletion",
        "kms:UpdateKeyDescription"
      ],
      "Resource": "*"
    },
    {
      "Sid": "TheBoundSignerOnly",
      "Effect": "Allow",
      "Principal": {"AWS": ["${signer_role_arn}"]},
      "Action": ["kms:Sign", "kms:GetPublicKey", "kms:DescribeKey"],
      "Resource": "*",
      "Condition": {
        "StringEquals": {
          "kms:CallerAccount": "${account_id}"
        }
      }
    },
    {
      "Sid": "PublicKeyExportForTrustPublication",
      "Effect": "Allow",
      "Principal": {"AWS": ${public_key_reader_arns}},
      "Action": ["kms:GetPublicKey", "kms:DescribeKey", "kms:ListResourceTags"],
      "Resource": "*"
    },
    {
      "Sid": "DenySignToEveryOtherPrincipal",
      "Effect": "Deny",
      "Principal": "*",
      "Action": "kms:Sign",
      "Resource": "*",
      "Condition": {"ArnNotEquals": {"aws:PrincipalArn": "${signer_role_arn}"}}
    },
    {
      "Sid": "DenyAnyOtherSigningAlgorithm",
      "Effect": "Deny",
      "Principal": "*",
      "Action": "kms:Sign",
      "Resource": "*",
      "Condition": {"StringNotEquals": {"kms:SigningAlgorithm": "${signing_algorithm}"}}
    },
    {
      "Sid": "DenyAnyOtherMessageType",
      "Effect": "Deny",
      "Principal": "*",
      "Action": "kms:Sign",
      "Resource": "*",
      "Condition": {"StringNotEquals": {"kms:MessageType": "${message_type}"}}
    },
    {
      "Sid": "DenyOtherAccounts",
      "Effect": "Deny",
      "Principal": "*",
      "Action": "kms:*",
      "Resource": "*",
      "Condition": {"StringNotEquals": {"kms:CallerAccount": "${account_id}"}}
    },
    {
      "Sid": "DenyPolicyAndLifecycleChangesExceptKeyAdministration",
      "Effect": "Deny",
      "Principal": "*",
      "Action": [
        "kms:PutKeyPolicy",
        "kms:ScheduleKeyDeletion",
        "kms:DisableKey",
        "kms:EnableKey",
        "kms:TagResource",
        "kms:UntagResource",
        "kms:CreateGrant"
      ],
      "Resource": "*",
      "Condition": {"ArnNotEquals": {"aws:PrincipalArn": ${key_admin_role_arns}}}
    }
  ]
}
