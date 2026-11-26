{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "TrustResourcePoliciesOnTheNamedTrustResources",
      "Effect": "Allow",
      "Action": [
        "dynamodb:PutResourcePolicy", "dynamodb:GetResourcePolicy", "dynamodb:DescribeTable",
        "secretsmanager:PutResourcePolicy", "secretsmanager:GetResourcePolicy", "secretsmanager:DescribeSecret"
      ],
      "Resource": [
        "arn:aws:dynamodb:${region}:${account_id}:table/panasa-${environment}-activations",
        "arn:aws:secretsmanager:${region}:${account_id}:secret:panasa/${environment}/tenants/*"
      ]
    },
    {
      "Sid": "CreateTrustKeysOnlyWithTheirPurposeTag",
      "Effect": "Allow",
      "Action": ["kms:CreateKey", "kms:TagResource"],
      "Resource": "*",
      "Condition": {
        "StringEquals": {"aws:RequestedRegion": "${region}"},
        "ForAllValues:StringEquals": {"aws:TagKeys": ["panasa:purpose", "panasa:environment", "panasa:managed-by", "panasa:stack"]},
        "StringLike": {"aws:RequestTag/panasa:purpose": ["activation-records", "revocation-ledger"]}
      }
    },
    {
      "Sid": "ManageTrustKeyPoliciesOnly",
      "Effect": "Allow",
      "Action": [
        "kms:PutKeyPolicy", "kms:GetKeyPolicy", "kms:DescribeKey", "kms:EnableKeyRotation",
        "kms:GetKeyRotationStatus", "kms:ListResourceTags"
      ],
      "Resource": "*",
      "Condition": {"StringEquals": {"aws:ResourceTag/panasa:purpose": ["activation-records", "revocation-ledger"]}}
    },
    {
      "Sid": "RevocationLedgerBucketOnly",
      "Effect": "Allow",
      "Action": [
        "s3:CreateBucket", "s3:PutBucketVersioning", "s3:PutEncryptionConfiguration",
        "s3:PutBucketPublicAccessBlock", "s3:PutBucketOwnershipControls", "s3:PutBucketPolicy",
        "s3:PutBucketObjectLockConfiguration", "s3:PutBucketTagging",
        "s3:GetBucket*", "s3:GetEncryptionConfiguration", "s3:GetLifecycleConfiguration",
        "s3:GetReplicationConfiguration", "s3:GetAccelerateConfiguration", "s3:ListBucket"
      ],
      "Resource": ["arn:aws:s3:::panasa-${environment}-revocation-ledger-*"]
    },
    {
      "Sid": "EvidenceMonitoringAlarmsOnly",
      "Effect": "Allow",
      "Action": [
        "cloudwatch:PutMetricAlarm", "cloudwatch:DescribeAlarms", "cloudwatch:ListTagsForResource",
        "cloudwatch:TagResource", "cloudwatch:UntagResource"
      ],
      "Resource": ["arn:aws:cloudwatch:${region}:${account_id}:alarm:panasa-${environment}-evidence-*"]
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
      "Sid": "NeverDeleteEvidenceOrWeakenRetention",
      "Effect": "Deny",
      "Action": [
        "s3:DeleteBucket", "s3:DeleteObject", "s3:DeleteObjectVersion", "s3:BypassGovernanceRetention",
        "s3:PutObjectRetention", "s3:PutObjectLegalHold", "s3:PutLifecycleConfiguration",
        "s3:DeleteBucketPolicy", "kms:ScheduleKeyDeletion", "kms:DisableKey",
        "dynamodb:DeleteResourcePolicy", "dynamodb:DeleteTable", "secretsmanager:DeleteResourcePolicy",
        "secretsmanager:DeleteSecret", "cloudwatch:DeleteAlarms", "cloudwatch:DisableAlarmActions"
      ],
      "Resource": "*"
    },
    {
      "Sid": "NeverHandlesTrustContent",
      "Effect": "Deny",
      "Action": [
        "s3:PutObject", "s3:GetObject", "s3:GetObjectVersion",
        "secretsmanager:GetSecretValue", "secretsmanager:PutSecretValue", "secretsmanager:UpdateSecretVersionStage",
        "dynamodb:PutItem", "dynamodb:UpdateItem", "dynamodb:DeleteItem", "dynamodb:BatchWriteItem",
        "dynamodb:GetItem", "dynamodb:Query", "dynamodb:Scan",
        "kms:Sign", "kms:Encrypt", "kms:GenerateDataKey", "kms:CreateGrant"
      ],
      "NotResource": ["${state_bucket_arn}/${state_key_prefix}*", "${state_kms_key_arn}"]
    },
    {
      "Sid": "NoEscalation",
      "Effect": "Deny",
      "Action": [
        "iam:*", "organizations:*", "account:*", "sts:AssumeRole", "sts:AssumeRoleWithWebIdentity",
        "ecs:*", "ecr:*", "lambda:*"
      ],
      "Resource": "*"
    }
  ]
}
