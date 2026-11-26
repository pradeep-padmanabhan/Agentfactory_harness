{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "AuditBucketOnly",
      "Effect": "Allow",
      "Action": [
        "s3:CreateBucket", "s3:PutBucketVersioning", "s3:PutEncryptionConfiguration",
        "s3:PutBucketPublicAccessBlock", "s3:PutBucketOwnershipControls", "s3:PutBucketPolicy",
        "s3:PutBucketObjectLockConfiguration", "s3:PutBucketTagging",
        "s3:GetBucket*", "s3:GetEncryptionConfiguration", "s3:GetLifecycleConfiguration",
        "s3:GetReplicationConfiguration", "s3:GetAccelerateConfiguration", "s3:ListBucket"
      ],
      "Resource": ["arn:aws:s3:::${audit_bucket_name}"]
    },
    {
      "Sid": "AuditKeyAndTopic",
      "Effect": "Allow",
      "Action": [
        "kms:CreateKey", "kms:PutKeyPolicy", "kms:EnableKeyRotation", "kms:TagResource", "kms:DescribeKey",
        "kms:GetKeyPolicy", "kms:GetKeyRotationStatus", "kms:ListResourceTags",
        "sns:CreateTopic", "sns:SetTopicAttributes", "sns:GetTopicAttributes", "sns:TagResource", "sns:ListTagsForResource"
      ],
      "Resource": "*",
      "Condition": {"StringEquals": {"aws:RequestedRegion": "${region}"}}
    },
    {
      "Sid": "StateAccess",
      "Effect": "Allow",
      "Action": ["s3:GetObject", "s3:PutObject", "s3:DeleteObject"],
      "Resource": ["${state_bucket_arn}/${state_key_prefix}*"]
    },
    {
      "Sid": "StateKey",
      "Effect": "Allow",
      "Action": ["kms:Decrypt", "kms:Encrypt", "kms:GenerateDataKey"],
      "Resource": ["${state_kms_key_arn}"]
    },
    {
      "Sid": "VerifierRoleOnlyWithBoundary",
      "Effect": "Allow",
      "Action": ["iam:CreateRole", "iam:PutRolePolicy"],
      "Resource": "arn:aws:iam::${account_id}:role/panasa-${environment}-trust-audit-*",
      "Condition": {"StringEquals": {"iam:PermissionsBoundary": "${boundary_arn}"}}
    },
    {
      "Sid": "ManageVerifierRole",
      "Effect": "Allow",
      "Action": ["iam:GetRole", "iam:GetRolePolicy", "iam:ListRolePolicies", "iam:ListAttachedRolePolicies", "iam:TagRole", "iam:ListRoleTags"],
      "Resource": "arn:aws:iam::${account_id}:role/panasa-${environment}-trust-audit-*"
    },
    {
      "Sid": "NeverDeleteEvidenceOrWeakenRetention",
      "Effect": "Deny",
      "Action": [
        "s3:DeleteBucket", "s3:DeleteObject", "s3:DeleteObjectVersion", "s3:BypassGovernanceRetention",
        "s3:PutObjectRetention", "s3:PutObjectLegalHold", "s3:PutLifecycleConfiguration",
        "s3:DeleteBucketPolicy", "kms:ScheduleKeyDeletion", "kms:DisableKey", "iam:DeleteRole", "iam:DeleteRolePolicy"
      ],
      "Resource": "*"
    },
    {
      "Sid": "EvidenceAlarmsOnlyBySecurityBootstrap",
      "Effect": "Deny",
      "Action": [
        "cloudwatch:PutMetricAlarm", "cloudwatch:DeleteAlarms", "cloudwatch:DisableAlarmActions",
        "cloudwatch:SetAlarmState", "cloudwatch:TagResource", "cloudwatch:UntagResource"
      ],
      "Resource": ["arn:aws:cloudwatch:${region}:${account_id}:alarm:panasa-${environment}-evidence-*"]
    },
    {
      "Sid": "RevocationLedgerOnlyBySecurityBootstrap",
      "Effect": "Deny",
      "Action": ["s3:*"],
      "Resource": ["arn:aws:s3:::panasa-${environment}-revocation-ledger-*", "arn:aws:s3:::panasa-${environment}-revocation-ledger-*/*"]
    },
    {
      "Sid": "RevocationLedgerKeyOnlyBySecurityBootstrap",
      "Effect": "Deny",
      "Action": ["kms:PutKeyPolicy", "kms:TagResource", "kms:UntagResource", "kms:CreateGrant", "kms:ScheduleKeyDeletion", "kms:DisableKey"],
      "Resource": "*",
      "Condition": {"StringEquals": {"aws:ResourceTag/panasa:purpose": "revocation-ledger"}}
    },
    {
      "Sid": "NoEscalation",
      "Effect": "Deny",
      "Action": [
        "iam:CreateUser", "iam:CreateAccessKey", "iam:AttachRolePolicy", "iam:CreatePolicy",
        "iam:CreatePolicyVersion", "iam:DeleteRolePermissionsBoundary", "iam:PassRole",
        "organizations:*", "account:*", "sts:AssumeRole"
      ],
      "Resource": "*"
    },
    {
      "Sid": "NeverTouchPipelineIdentities",
      "Effect": "Deny",
      "Action": "iam:*",
      "Resource": ["${apply_role_arn}", "${boundary_arn}", "arn:aws:iam::${account_id}:oidc-provider/*"]
    }
  ]
}
