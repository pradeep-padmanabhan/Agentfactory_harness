# D16F F7.1 (AR-1124-9, F71-D1/D1a): customer-owned revocation ledger (terraform test, MOCKED
# provider; nothing applied, no bucket created, no real S3/IAM/KMS evaluation).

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
  mock_resource "aws_kms_key" {
    defaults = {
      arn = "arn:aws:kms:eu-west-2:222222222222:key/ledger"
    }
  }
}

variables {
  environment              = "nonprod"
  workload_account_id      = "111111111111"
  trust_publisher_role_arn = "arn:aws:iam::111111111111:role/customer-trust-publisher"
  break_glass_role_arn     = "arn:aws:iam::222222222222:role/break-glass"
  tenant_runtime_role_arns = {
    "synthetic-a" = "arn:aws:iam::111111111111:role/panasa-nonprod-rt-tenant-synthetic-a-task"
    "synthetic-b" = "arn:aws:iam::111111111111:role/panasa-nonprod-rt-tenant-synthetic-b-task"
  }
}

run "compliance_locked_versioned_private_and_customer_encrypted" {
  command = apply

  assert {
    condition     = aws_s3_bucket.ledger.bucket == "panasa-nonprod-revocation-ledger-222222222222" && output.bucket_owner == "222222222222"
    error_message = "The bucket is named for and owned by the logging account."
  }
  assert {
    condition     = aws_s3_bucket.ledger.object_lock_enabled == true && aws_s3_bucket.ledger.force_destroy == false
    error_message = "Object Lock on; never force-destroyed."
  }
  assert {
    condition     = aws_s3_bucket_object_lock_configuration.ledger.rule[0].default_retention[0].mode == "COMPLIANCE" && aws_s3_bucket_object_lock_configuration.ledger.rule[0].default_retention[0].days == 1
    error_message = "COMPLIANCE default retention (1-day rehearsal default)."
  }
  assert {
    condition     = aws_s3_bucket_versioning.ledger.versioning_configuration[0].status == "Enabled"
    error_message = "Versioning on (replacements and delete markers are visible to the runtime)."
  }
  assert {
    condition = (
      aws_s3_bucket_public_access_block.ledger.block_public_acls && aws_s3_bucket_public_access_block.ledger.block_public_policy &&
      aws_s3_bucket_public_access_block.ledger.ignore_public_acls && aws_s3_bucket_public_access_block.ledger.restrict_public_buckets &&
      aws_s3_bucket_ownership_controls.ledger.rule[0].object_ownership == "BucketOwnerEnforced"
    )
    error_message = "Public access blocked; bucket-owner-enforced."
  }
  assert {
    condition = alltrue([
      for r in aws_s3_bucket_server_side_encryption_configuration.ledger.rule :
      r.apply_server_side_encryption_by_default[0].sse_algorithm == "aws:kms" && r.apply_server_side_encryption_by_default[0].kms_master_key_id == aws_kms_key.ledger.arn && r.bucket_key_enabled == false
    ])
    error_message = "SSE-KMS with the logging-account key; no bucket key (per-tenant encryption context)."
  }
  assert {
    condition     = aws_kms_key.ledger.tags["panasa:purpose"] == "revocation-ledger"
    error_message = "The key carries the purpose tag the pipelines' key-policy denies match."
  }
  assert {
    condition     = output.object_key_layout == "revocations/<tenant_id>/<sequence:010d>.json"
    error_message = "Fixed object key layout."
  }
}

run "writes_are_write_once_and_only_by_the_trust_publisher" {
  command = apply

  assert {
    condition     = one([for s in jsondecode(output.bucket_policy_json).Statement : s.Condition.Null["s3:if-none-match"] if s.Sid == "WriteOnce"]) == "true"
    error_message = "An unconditional PutObject is denied."
  }
  assert {
    condition     = one([for s in jsondecode(output.bucket_policy_json).Statement : s.Condition.ArnNotEquals["aws:PrincipalArn"] if s.Sid == "OnlyTheTrustPublisherWrites"]) == var.trust_publisher_role_arn
    error_message = "Only the trust publisher may write."
  }
  assert {
    condition     = one([for s in jsondecode(output.bucket_policy_json).Statement : s.NotResource if s.Sid == "WritesOnlyUnderRevocations"]) == "arn:aws:s3:::panasa-nonprod-revocation-ledger-222222222222/revocations/*"
    error_message = "Writes only under revocations/."
  }
  assert {
    condition     = one([for s in jsondecode(output.bucket_policy_json).Statement : s.Condition.Bool["aws:SecureTransport"] if s.Sid == "TlsOnly"]) == "false"
    error_message = "TLS only."
  }
}

run "deletes_retention_and_configuration_changes_are_break_glass_only" {
  command = apply

  assert {
    condition = alltrue([
      for a in [
        "s3:DeleteObject", "s3:DeleteObjectVersion", "s3:PutObjectRetention", "s3:BypassGovernanceRetention",
        "s3:PutObjectLegalHold", "s3:PutLifecycleConfiguration", "s3:PutBucketObjectLockConfiguration",
        "s3:PutBucketVersioning", "s3:PutBucketPolicy", "s3:PutEncryptionConfiguration",
      ] :
      contains(one([for s in jsondecode(output.bucket_policy_json).Statement : s.Action if s.Sid == "ProtectTheLedger"]), a)
    ])
    error_message = "Deletion, retention, lifecycle, lock, versioning, encryption and policy changes are protected."
  }
  assert {
    condition     = one([for s in jsondecode(output.bucket_policy_json).Statement : s.Condition.ArnNotEquals["aws:PrincipalArn"] if s.Sid == "ProtectTheLedger"]) == var.break_glass_role_arn
    error_message = "Break-glass is the only exception."
  }
}

run "each_tenant_runtime_reads_only_its_own_prefix" {
  command = apply

  assert {
    condition = (
      one([for s in jsondecode(output.bucket_policy_json).Statement : s.Condition.StringEquals["s3:prefix"] if s.Sid == "TenantSyntheticAListsOnlyItsOwnPrefix"]) == "revocations/synthetic-a/" &&
      jsonencode(one([for s in jsondecode(output.bucket_policy_json).Statement : s.Action if s.Sid == "TenantSyntheticAListsOnlyItsOwnPrefix"])) == jsonencode(["s3:ListBucket", "s3:ListBucketVersions"])
    )
    error_message = "Version listing only with this tenant's prefix."
  }
  assert {
    condition = (
      one([for s in jsondecode(output.bucket_policy_json).Statement : s.Resource if s.Sid == "TenantSyntheticBReadsOnlyItsOwnEntries"]) == "arn:aws:s3:::panasa-nonprod-revocation-ledger-222222222222/revocations/synthetic-b/*" &&
      one([for s in jsondecode(output.bucket_policy_json).Statement : s.Principal.AWS if s.Sid == "TenantSyntheticBReadsOnlyItsOwnEntries"]) == "arn:aws:iam::111111111111:role/panasa-nonprod-rt-tenant-synthetic-b-task"
    )
    error_message = "Tenant B's runtime reads only tenant B's entries."
  }
  assert {
    condition = length(setintersection(
      toset(flatten([for s in jsondecode(output.bucket_policy_json).Statement : flatten([s.Action]) if s.Effect == "Allow" && can(regex("^Tenant", s.Sid))])),
      toset(["s3:PutObject", "s3:DeleteObject", "s3:DeleteObjectVersion", "s3:PutObjectRetention"])
    )) == 0
    error_message = "A runtime can never write, delete or change retention."
  }
}

run "the_key_decrypts_for_each_runtime_only_via_s3_and_only_its_own_prefix" {
  command = apply

  assert {
    condition = one([
      for s in jsondecode(aws_kms_key.ledger.policy).Statement : s.Condition.StringLike["kms:EncryptionContext:aws:s3:arn"]
      if s.Sid == "TenantSyntheticADecryptsOnlyItsOwnEntries"
    ]) == "arn:aws:s3:::panasa-nonprod-revocation-ledger-222222222222/revocations/synthetic-a/*"
    error_message = "Decrypt is scoped to the tenant's own objects."
  }
  assert {
    condition = alltrue([
      for s in jsondecode(aws_kms_key.ledger.policy).Statement : s.Condition.StringEquals["kms:ViaService"] == "s3.eu-west-2.amazonaws.com"
      if can(regex("^Tenant", s.Sid)) || s.Sid == "TrustPublisherEncryptsViaS3"
    ])
    error_message = "Key use only through S3."
  }
  assert {
    condition = (
      one([for s in jsondecode(aws_kms_key.ledger.policy).Statement : s.Action if s.Sid == "TenantSyntheticADecryptsOnlyItsOwnEntries"]) == ["kms:Decrypt"] &&
      contains(one([for s in jsondecode(aws_kms_key.ledger.policy).Statement : s.Action if s.Sid == "TrustPublisherEncryptsViaS3"]), "kms:GenerateDataKey")
    )
    error_message = "Runtimes decrypt only; the publisher encrypts."
  }
}

run "the_retention_is_configurable_and_bounded" {
  command = apply
  variables {
    retention_days = 400
  }
  assert {
    condition     = aws_s3_bucket_object_lock_configuration.ledger.rule[0].default_retention[0].days == 400
    error_message = "Retention is configurable."
  }
}

run "a_zero_or_fractional_retention_is_refused" {
  command = plan
  variables {
    retention_days = 0.5
  }
  expect_failures = [var.retention_days]
}

run "the_workload_account_cannot_hold_the_ledger" {
  command = plan
  variables {
    workload_account_id = "222222222222"
  }
  expect_failures = [check.separate_accounts]
}
