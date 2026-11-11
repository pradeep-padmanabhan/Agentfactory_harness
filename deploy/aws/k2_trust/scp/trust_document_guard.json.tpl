{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "OnlyThePublisherWritesTrustParameters",
      "Effect": "Deny",
      "Action": [
        "ssm:PutParameter",
        "ssm:DeleteParameter",
        "ssm:DeleteParameters",
        "ssm:LabelParameterVersion",
        "ssm:UnlabelParameterVersion",
        "ssm:AddTagsToResource",
        "ssm:RemoveTagsFromResource"
      ],
      "Resource": "arn:aws:ssm:*:*:parameter/panasa/*/operator-assertion-trust",
      "Condition": {"ArnNotLike": {"aws:PrincipalArn": ${publisher_role_arns}}}
    },
    {
      "Sid": "OnlyTheTrustSignerSignsTrustDocuments",
      "Effect": "Deny",
      "Action": "kms:Sign",
      "Resource": "*",
      "Condition": {
        "StringEquals": {"aws:ResourceTag/panasa:purpose": "trust_document"},
        "ArnNotLike": {"aws:PrincipalArn": ${trust_signer_role_arns}}
      }
    },
    {
      "Sid": "TrustSigningKeysKeepTheirPolicyAndTags",
      "Effect": "Deny",
      "Action": [
        "kms:PutKeyPolicy",
        "kms:CreateGrant",
        "kms:TagResource",
        "kms:UntagResource",
        "kms:ScheduleKeyDeletion",
        "kms:DisableKey"
      ],
      "Resource": "*",
      "Condition": {
        "StringEquals": {"aws:ResourceTag/panasa:purpose": "trust_document"},
        "ArnNotLike": {"aws:PrincipalArn": ${key_admin_role_arns}}
      }
    }
  ]
}
