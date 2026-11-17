# Immutable audit bucket (terraform test, MOCKED provider).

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

variables {
  environment              = "nonprod"
  bucket_name              = "panasa-nonprod-trust-audit-222222222222"
  workload_account_id      = "111111111111"
  exporter_role_arn        = "arn:aws:iam::111111111111:role/panasa-nonprod-trust-audit-exporter-task"
  migration_role_arn       = "arn:aws:iam::111111111111:role/panasa-nonprod-db-migration-task"
  retention_admin_role_arn = "arn:aws:iam::222222222222:role/panasa-logging-retention-admin"
  key_admin_role_arns      = ["arn:aws:iam::222222222222:role/panasa-logging-retention-admin"]
}

run "compliance_mode_locked_and_customer_encrypted" {
  command = apply # mocked: computed values (key ARN, policy) become known

  assert {
    condition     = aws_s3_bucket.audit.object_lock_enabled == true && aws_s3_bucket.audit.force_destroy == false
    error_message = "Object Lock on; never force-destroyed."
  }
  assert {
    condition     = aws_s3_bucket_object_lock_configuration.audit.rule[0].default_retention[0].mode == "COMPLIANCE"
    error_message = "COMPLIANCE default retention."
  }
  assert {
    condition     = aws_s3_bucket_object_lock_configuration.audit.rule[0].default_retention[0].days == 1
    error_message = "1-day rehearsal retention by default (E-4)."
  }
  assert {
    condition     = one([for r in aws_s3_bucket_server_side_encryption_configuration.audit.rule : r.apply_server_side_encryption_by_default[0].sse_algorithm]) == "aws:kms"
    error_message = "SSE-KMS with the logging-account key."
  }
  assert {
    condition     = contains([for s in jsondecode(aws_s3_bucket_policy.audit.policy).Statement : s.Sid], "MigrationRoleNoAccess")
    error_message = "The migration role is denied every S3 action (K2E2-N2)."
  }
}

run "same_account_custody_is_refused" {
  command = plan
  variables {
    workload_account_id = "222222222222"
  }
  expect_failures = [check.separate_accounts]
}
