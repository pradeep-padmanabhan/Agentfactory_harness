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

# --- D16F F7 closure (AR-1124-14, Option A): per-tenant exporter roles -----------------------

run "without_tenant_exporters_the_policy_is_unchanged" {
  command = apply
  assert {
    condition = one([
      for s in jsondecode(aws_s3_bucket_policy.audit.policy).Statement : s.Principal.AWS
      if s.Sid == "ExporterCheckDestination"
    ]) == "arn:aws:iam::111111111111:role/panasa-nonprod-trust-audit-exporter-task"
    error_message = "One exporter principal stays a plain string, as before."
  }
  assert {
    condition     = length([for s in jsondecode(aws_s3_bucket_policy.audit.policy).Statement : s if startswith(s.Sid, "TenantExporter")]) == 0
    error_message = "No tenant statement without tenant exporters."
  }
  assert {
    condition     = length([for s in jsondecode(aws_kms_key.audit.policy).Statement : s if s.Sid == "TenantExportersEncryptViaS3"]) == 0
    error_message = "No tenant key statement without tenant exporters."
  }
}

run "each_tenant_exporter_is_confined_to_its_own_run_audit_stream" {
  command = apply
  variables {
    tenant_exporter_role_arns = {
      "synthetic-b" = "arn:aws:iam::111111111111:role/panasa-nonprod-evidence-exporter-synthetic-b"
      "synthetic-a" = "arn:aws:iam::111111111111:role/panasa-nonprod-evidence-exporter-synthetic-a"
    }
  }
  assert {
    condition = one([
      for s in jsondecode(aws_s3_bucket_policy.audit.policy).Statement : s.Resource
      if s.Sid == "TenantExporterWrite0"
    ]) == ["arn:aws:s3:::panasa-nonprod-trust-audit-222222222222/panasa-trust-audit/synthetic-a/run-audit.*"]
    error_message = "Tenant A (sorted first) writes only under its own run-audit stream."
  }
  assert {
    condition = one([
      for s in jsondecode(aws_s3_bucket_policy.audit.policy).Statement : s.Principal.AWS
      if s.Sid == "TenantExporterWrite1"
    ]) == "arn:aws:iam::111111111111:role/panasa-nonprod-evidence-exporter-synthetic-b"
    error_message = "Tenant B's statement names tenant B's role only."
  }
  assert {
    condition = one([
      for s in jsondecode(aws_s3_bucket_policy.audit.policy).Statement : s.Condition.ArnNotEquals["aws:PrincipalArn"]
      if s.Sid == "OnlyTheExporterWrites"
      ]) == [
      "arn:aws:iam::111111111111:role/panasa-nonprod-trust-audit-exporter-task",
      "arn:aws:iam::111111111111:role/panasa-nonprod-evidence-exporter-synthetic-a",
      "arn:aws:iam::111111111111:role/panasa-nonprod-evidence-exporter-synthetic-b",
    ]
    error_message = "The single-writer deny excepts exactly the trust-audit exporter and the named tenant exporters."
  }
  assert {
    condition     = length([for s in jsondecode(aws_s3_bucket_policy.audit.policy).Statement : s if s.Effect == "Allow" && try(s.Principal.AWS == "*", false)]) == 0
    error_message = "No Allow to a wildcard principal."
  }
  assert {
    condition = one([
      for s in jsondecode(aws_kms_key.audit.policy).Statement : s.Condition.StringEquals["kms:EncryptionContext:aws:s3:arn"]
      if s.Sid == "TenantExportersEncryptViaS3"
    ]) == "arn:aws:s3:::panasa-nonprod-trust-audit-222222222222"
    error_message = "Tenant exporters use the key only through S3 for this bucket."
  }
  assert {
    condition = length(one([
      for s in jsondecode(aws_kms_key.audit.policy).Statement : s.Principal.AWS
      if s.Sid == "TenantExportersEncryptViaS3"
    ])) == 2
    error_message = "Exactly the tenant exporters are key principals."
  }
  assert {
    condition     = contains([for s in jsondecode(aws_s3_bucket_policy.audit.policy).Statement : s.Sid], "ProtectRetentionControls")
    error_message = "Retention controls stay protected from every exporter."
  }
}

run "twenty_five_tenants_fit_the_bucket_policy_limit" {
  command = apply
  variables {
    tenant_exporter_role_arns = {
      for i in range(25) : format("tenant-with-a-long-identifier-for-sizing-%02d", i) => format("arn:aws:iam::111111111111:role/panasa-nonprod-evidence-exporter-tenant-with-a-long-identifier-for-sizing-%02d", i)
    }
  }
  assert {
    condition     = length(jsonencode(jsondecode(aws_s3_bucket_policy.audit.policy))) <= 20480
    error_message = "25 tenant exporters stay within the 20 KB bucket policy limit."
  }
}

run "a_twenty_sixth_tenant_is_refused" {
  command = plan
  variables {
    tenant_exporter_role_arns = {
      for i in range(26) : format("t%02d", i) => format("arn:aws:iam::111111111111:role/exporter-t%02d", i)
    }
  }
  expect_failures = [var.tenant_exporter_role_arns]
}

run "a_tenant_exporter_from_another_account_is_refused" {
  command = plan
  variables {
    tenant_exporter_role_arns = { "synthetic-a" = "arn:aws:iam::999999999999:role/exporter-a" }
  }
  expect_failures = [var.tenant_exporter_role_arns]
}

run "one_role_for_two_tenants_is_refused" {
  command = plan
  variables {
    tenant_exporter_role_arns = {
      "synthetic-a" = "arn:aws:iam::111111111111:role/shared-exporter"
      "synthetic-b" = "arn:aws:iam::111111111111:role/shared-exporter"
    }
  }
  expect_failures = [var.tenant_exporter_role_arns]
}
