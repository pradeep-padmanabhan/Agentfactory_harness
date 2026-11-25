{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "WorkloadServiceActionsCeiling",
      "Effect": "Allow",
      "Action": [
        "logs:CreateLogStream",
        "logs:PutLogEvents",
        "logs:DescribeLogStreams",
        "cloudwatch:PutMetricData",
        "xray:PutTraceSegments",
        "xray:PutTelemetryRecords",
        "ecr:GetAuthorizationToken",
        "ecr:BatchGetImage",
        "ecr:GetDownloadUrlForLayer",
        "ecr:BatchCheckLayerAvailability",
        "secretsmanager:GetSecretValue",
        "cognito-idp:AdminUserGlobalSignOut",
        "ssm:GetParameter",
        "ssm:GetParameters",
        "kms:Decrypt",
        "kms:Encrypt",
        "kms:GenerateDataKey",
        "kms:Sign",
        "kms:GetPublicKey",
        "kms:DescribeKey",
        "s3:GetObject",
        "s3:PutObject",
        "s3:ListBucket",
        "s3:GetObjectVersion",
        "s3:ListBucketVersions",
        "s3:GetBucketObjectLockConfiguration",
        "s3:GetBucketVersioning",
        "s3:GetEncryptionConfiguration",
        "s3:PutObjectRetention",
        "sns:Publish",
        "bedrock:InvokeModel",
        "bedrock:InvokeModelWithResponseStream",
        "bedrock:CountTokens",
        "bedrock:GetFoundationModel",
        "bedrock:ListFoundationModels",
        "dynamodb:GetItem",
        "dynamodb:PutItem",
        "dynamodb:UpdateItem",
        "dynamodb:Query"
      ],
      "Resource": "*"
    },
    {
      "Sid": "NoIdentityOrAccountChanges",
      "Effect": "Deny",
      "Action": ["iam:*", "organizations:*", "account:*", "sts:AssumeRole"],
      "Resource": "*"
    },
    {
      "Sid": "NeverWeakenAuditRetention",
      "Effect": "Deny",
      "Action": [
        "s3:BypassGovernanceRetention",
        "s3:PutBucketObjectLockConfiguration",
        "s3:PutObjectLegalHold",
        "s3:DeleteObjectVersion",
        "s3:PutBucketPolicy",
        "s3:DeleteBucketPolicy",
        "s3:PutLifecycleConfiguration"
      ],
      "Resource": "*"
    }
  ]
}
