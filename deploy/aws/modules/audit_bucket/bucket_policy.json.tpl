{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "ExporterCrossAccountWrite",
      "Effect": "Allow",
      "Principal": {"AWS": "${exporter_role_arn}"},
      "Action": ["s3:PutObject", "s3:PutObjectRetention", "s3:GetObject"],
      "Resource": ["${bucket_arn}/${key_prefix}*"]
    },
    ${tenant_exporter_statements}{
      "Sid": "ExporterCheckDestination",
      "Effect": "Allow",
      "Principal": {"AWS": ${exporter_principals}},
      "Action": ["s3:GetBucketObjectLockConfiguration", "s3:GetBucketVersioning", "s3:GetEncryptionConfiguration"],
      "Resource": ["${bucket_arn}"]
    },
    {
      "Sid": "OnlyTheExporterWrites",
      "Effect": "Deny",
      "Principal": "*",
      "Action": ["s3:PutObject", "s3:PutObjectRetention"],
      "Resource": ["${bucket_arn}/${key_prefix}*"],
      "Condition": {"ArnNotEquals": {"aws:PrincipalArn": ${exporter_principals}}}
    },
    {
      "Sid": "MigrationRoleNoAccess",
      "Effect": "Deny",
      "Principal": "*",
      "Action": "s3:*",
      "Resource": ["${bucket_arn}", "${bucket_arn}/*"],
      "Condition": {"ArnEquals": {"aws:PrincipalArn": "${migration_role_arn}"}}
    },
    {
      "Sid": "TlsOnly",
      "Effect": "Deny",
      "Principal": "*",
      "Action": "s3:*",
      "Resource": ["${bucket_arn}", "${bucket_arn}/*"],
      "Condition": {"Bool": {"aws:SecureTransport": "false"}}
    },
    {
      "Sid": "RequireWriteOnce",
      "Effect": "Deny",
      "Principal": "*",
      "Action": "s3:PutObject",
      "Resource": ["${bucket_arn}/${key_prefix}*"],
      "Condition": {"Null": {"s3:if-none-match": "true"}}
    },
    {
      "Sid": "CustomerKeyOnly",
      "Effect": "Deny",
      "Principal": "*",
      "Action": "s3:PutObject",
      "Resource": ["${bucket_arn}/${key_prefix}*"],
      "Condition": {"StringNotEquals": {"s3:x-amz-server-side-encryption-aws-kms-key-id": "${kms_key_arn}"}}
    },
    {
      "Sid": "ProtectRetentionControls",
      "Effect": "Deny",
      "Principal": "*",
      "Action": [
        "s3:DeleteObject",
        "s3:DeleteObjectVersion",
        "s3:BypassGovernanceRetention",
        "s3:PutObjectLegalHold",
        "s3:PutBucketObjectLockConfiguration",
        "s3:PutBucketVersioning",
        "s3:PutEncryptionConfiguration",
        "s3:PutBucketPolicy",
        "s3:DeleteBucketPolicy",
        "s3:PutLifecycleConfiguration"
      ],
      "Resource": ["${bucket_arn}", "${bucket_arn}/*"],
      "Condition": {"ArnNotEquals": {"aws:PrincipalArn": "${retention_admin_role_arn}"}}
    }
  ]
}
