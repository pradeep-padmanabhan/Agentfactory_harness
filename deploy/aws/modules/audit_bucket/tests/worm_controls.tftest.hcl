# WORM audit bucket: independent validation of every retention/custody control (B2,
# AR-20261203-RELEASE-SECURITY-02). MOCKED provider; nothing is applied. The audit key gets a
# distinct ARN so "encrypted with THIS key" is actually checked. Request-level evaluation of the
# rendered policies: docs/architecture/evidence/d16f/b1b4_remediation/b2/worm/.

mock_provider "aws" {
  mock_data "aws_caller_identity" {
    defaults = {
      account_id = "222222222222"
    }
  }
  mock_data "aws_region" {
    defaults = {
      region = "eu-west-2"
    }
  }
  mock_data "aws_partition" {
    defaults = {
      partition = "aws"
    }
  }
}

override_resource {
  target = aws_kms_key.audit
  values = {
    arn = "arn:aws:kms:eu-west-2:222222222222:key/cccccccc-0000-0000-0000-00000000000c"
  }
}

override_resource {
  target = aws_iam_role.verifier
  values = {
    arn = "arn:aws:iam::222222222222:role/panasa-nonprod-trust-audit-verifier"
  }
}

variables {
  environment              = "nonprod"
  bucket_name              = "panasa-nonprod-trust-audit-222222222222"
  workload_account_id      = "111111111111"
  exporter_role_arn        = "arn:aws:iam::111111111111:role/panasa-nonprod-trust-audit-exporter-task"
  migration_role_arn       = "arn:aws:iam::111111111111:role/panasa-nonprod-db-migration-task"
  retention_admin_role_arn = "arn:aws:iam::222222222222:role/panasa-logging-retention-admin"
  key_admin_role_arns      = ["arn:aws:iam::222222222222:role/panasa-logging-key-admin"]
  tenant_exporter_role_arns = {
    "synthetic-a" = "arn:aws:iam::111111111111:role/panasa-nonprod-evidence-exporter-synthetic-a"
  }
}

run "lock_versioning_privacy_and_customer_key" {
  command = apply

  assert {
    condition     = aws_s3_bucket_versioning.audit.versioning_configuration[0].status == "Enabled"
    error_message = "Versioning must be enabled (Object Lock requires it)."
  }
  assert {
    condition = alltrue([
      aws_s3_bucket_public_access_block.audit.block_public_acls,
      aws_s3_bucket_public_access_block.audit.block_public_policy,
      aws_s3_bucket_public_access_block.audit.ignore_public_acls,
      aws_s3_bucket_public_access_block.audit.restrict_public_buckets,
    ])
    error_message = "All four public-access blocks must be on."
  }
  assert {
    condition     = aws_s3_bucket_ownership_controls.audit.rule[0].object_ownership == "BucketOwnerEnforced"
    error_message = "ACLs disabled: the bucket owner owns every object."
  }
  assert {
    condition     = one([for r in aws_s3_bucket_server_side_encryption_configuration.audit.rule : r.apply_server_side_encryption_by_default[0].kms_master_key_id]) == aws_kms_key.audit.arn
    error_message = "The default encryption key is the logging account's own audit key."
  }
  assert {
    condition     = aws_kms_key.audit.enable_key_rotation && aws_kms_key.audit.deletion_window_in_days == 30
    error_message = "Key rotation on; 30-day deletion window."
  }
}

run "writes_are_single_writer_write_once_tls_and_customer_key_only" {
  command = apply

  assert {
    condition = one([
      for s in jsondecode(aws_s3_bucket_policy.audit.policy).Statement : s.Condition.StringNotEquals["s3:x-amz-server-side-encryption-aws-kms-key-id"]
      if s.Sid == "CustomerKeyOnly" && s.Effect == "Deny"
    ]) == aws_kms_key.audit.arn
    error_message = "Every evidence PUT must name the audit key."
  }
  assert {
    condition = one([
      for s in jsondecode(aws_s3_bucket_policy.audit.policy).Statement : s.Condition.Null["s3:if-none-match"]
      if s.Sid == "RequireWriteOnce" && s.Effect == "Deny"
    ]) == "true"
    error_message = "Every evidence PUT must be write-once (If-None-Match)."
  }
  assert {
    condition = one([
      for s in jsondecode(aws_s3_bucket_policy.audit.policy).Statement : s.Condition.Bool["aws:SecureTransport"]
      if s.Sid == "TlsOnly" && s.Effect == "Deny" && s.Action == "s3:*"
    ]) == "false"
    error_message = "Plain HTTP is denied for every action."
  }
  assert {
    condition = alltrue([
      for s in jsondecode(aws_s3_bucket_policy.audit.policy).Statement :
      s.Effect == "Deny" || alltrue([for a in flatten([s.Action]) : !can(regex("Delete|Bypass|LegalHold|PutBucket|PutEncryption|PutLifecycle", a))])
    ])
    error_message = "No Allow grants delete, bypass, legal hold or bucket-configuration actions."
  }
  assert {
    # the verifier (logging account) is read-only
    condition = alltrue([
      for s in jsondecode(aws_iam_role_policy.verifier.policy).Statement :
      alltrue([for a in flatten([s.Action]) : can(regex("^(s3:(Get|List)|kms:(Decrypt|GenerateDataKey)$|sns:Publish$|cloudwatch:PutMetricData$)", a))])
    ])
    error_message = "The verifier may only read evidence, publish alerts and its own metrics."
  }
}

run "retention_controls_and_custody_are_protected" {
  command = apply

  assert {
    condition = length(setsubtract(
      ["s3:DeleteObject", "s3:DeleteObjectVersion", "s3:BypassGovernanceRetention", "s3:PutObjectLegalHold",
        "s3:PutBucketObjectLockConfiguration", "s3:PutBucketVersioning", "s3:PutEncryptionConfiguration",
      "s3:PutBucketPolicy", "s3:DeleteBucketPolicy", "s3:PutLifecycleConfiguration"],
      one([for s in jsondecode(aws_s3_bucket_policy.audit.policy).Statement : s.Action if s.Sid == "ProtectRetentionControls"])
    )) == 0
    error_message = "Every delete and retention-modifying action must be denied."
  }
  assert {
    condition = one([
      for s in jsondecode(aws_s3_bucket_policy.audit.policy).Statement : s.Condition.ArnNotEquals["aws:PrincipalArn"]
      if s.Sid == "ProtectRetentionControls"
    ]) == "arn:aws:iam::222222222222:role/panasa-logging-retention-admin"
    error_message = "Only the logging account's retention-admin (break-glass) role is exempt."
  }
  assert {
    condition = alltrue([
      for s in jsondecode(aws_kms_key.audit.policy).Statement :
      s.Sid == "MigrationRoleNever" ? (s.Effect == "Deny" && s.Action == "kms:*") : true
    ]) && length([for s in jsondecode(aws_kms_key.audit.policy).Statement : s if s.Sid == "MigrationRoleNever"]) == 1
    error_message = "The migration role is denied every use of the audit key."
  }
  assert {
    # every data-key grant is bound to S3 (or SNS for the alert topic) in this region
    condition = alltrue([
      for s in jsondecode(aws_kms_key.audit.policy).Statement :
      contains(["s3.eu-west-2.amazonaws.com", "sns.eu-west-2.amazonaws.com"], s.Condition.StringEquals["kms:ViaService"])
      if s.Effect == "Allow" && s.Sid != "KeyAdministration"
    ])
    error_message = "A data-key grant is not bound to S3/SNS in the bucket's region."
  }
  assert {
    condition = length(setintersection(
      toset(one([for s in jsondecode(aws_kms_key.audit.policy).Statement : s.Action if s.Sid == "KeyAdministration"])),
      toset(["kms:Decrypt", "kms:Encrypt", "kms:GenerateDataKey", "kms:ReEncrypt*", "kms:*"])
    )) == 0
    error_message = "Key administrators must not be able to read evidence."
  }
  assert {
    # no principal in the workload account may administer or decrypt with the key directly
    condition = alltrue([
      for s in jsondecode(aws_kms_key.audit.policy).Statement :
      s.Effect == "Deny" || s.Sid != "KeyAdministration" || alltrue([for p in flatten([s.Principal.AWS]) : startswith(p, "arn:aws:iam::222222222222:")])
    ])
    error_message = "Key administration stays in the logging account."
  }
}
