# Immutable audit storage in the SEPARATE logging account (D16E W5, K2E2-F3a). PREPARED, NOT
# APPLIED. Apply with the logging account's own deploy role; the workload account's roles
# have no permission here at all.
#
# - Object Lock COMPLIANCE default retention, versioning, bucket-owner-enforced ownership,
#   all public access blocked, SSE-KMS with a key that lives in THIS account.
# - The bucket policy (bucket_policy.json.tpl) carries every statement of
#   panasa_providers_aws.trust_audit_s3.iam_policies(...)["bucket"] (a providers-aws test
#   checks they stay in sync) plus the cross-account Allow the exporter needs and a
#   ProtectRetentionControls deny: only the named retention-admin (break-glass) role can change
#   lock, versioning, encryption, lifecycle or the policy itself. After the first apply, even
#   this stack's deploy role cannot weaken the retention controls (D16E G6).
# - The verifier role lives here and is read-only; alerts go to an SNS topic security
#   operations subscribes to.

terraform {
  required_version = ">= 1.6"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 6.0"
    }
  }
}

data "aws_caller_identity" "current" {}
data "aws_partition" "current" {}

variable "environment" {
  type = string
}

variable "bucket_name" {
  type = string
}

variable "workload_account_id" {
  type = string
  validation {
    condition     = can(regex("^[0-9]{12}$", var.workload_account_id))
    error_message = "workload_account_id must be a 12-digit account id."
  }
}

variable "exporter_role_arn" {
  description = "Trust-audit exporter role in the WORKLOAD account"
  type        = string
}

variable "tenant_exporter_role_arns" {
  description = <<-EOT
    D16F F7 closure (AR-1124-14, Option A): one audit evidence exporter role PER TENANT, in the
    WORKLOAD account (tenant id => role ARN). Created by the customer's IAM administrator with the
    security-evidence stack's tenant_exporter_policy_json. Each may write once and read back ONLY
    under <key_prefix><tenant>/run-audit.* and use the key only through S3 for this bucket. At
    most 25 per bucket (policy size); more tenants are sharded onto further evidence buckets.
    Empty = behaviour unchanged. Removing a tenant never deletes its retained evidence.
  EOT
  type        = map(string)
  default     = {}
  validation {
    condition     = length(var.tenant_exporter_role_arns) <= 25
    error_message = "At most 25 tenant exporters per evidence bucket; shard further tenants onto another bucket."
  }
  validation {
    condition = alltrue([
      for tenant, arn in var.tenant_exporter_role_arns :
      can(regex("^[A-Za-z0-9._-]{1,128}$", tenant)) && can(regex("^arn:aws:iam::${var.workload_account_id}:role/[A-Za-z0-9+=,.@_/-]{1,512}$", arn))
    ])
    error_message = "tenant_exporter_role_arns must map tenant ids to IAM roles in the workload account."
  }
  validation {
    condition     = length(distinct(values(var.tenant_exporter_role_arns))) == length(var.tenant_exporter_role_arns)
    error_message = "Each tenant needs its own exporter role (no role may serve two tenants)."
  }
}

variable "migration_role_arn" {
  description = "Database migration job role (denied every S3 action here, K2E2-N2)"
  type        = string
}

variable "retention_admin_role_arn" {
  description = "Break-glass role in THIS account; the only principal that may change retention controls"
  type        = string
}

variable "key_admin_role_arns" {
  type = list(string)
}

variable "retention_days" {
  description = "Default COMPLIANCE retention. Non-production rehearsal: 1 day (E-4)."
  type        = number
  default     = 1
  validation {
    condition     = var.retention_days >= 1
    error_message = "retention_days must be at least 1."
  }
}

variable "key_prefix" {
  description = "Object prefix the exporter writes under (trust_audit_s3.KEY_PREFIX)"
  type        = string
  default     = "panasa-trust-audit/"
}

variable "tags" {
  type    = map(string)
  default = {}
}

locals {
  tenant_exporters = [
    for i, tenant in sort(keys(var.tenant_exporter_role_arns)) : {
      sid    = "TenantExporterWrite${i}"
      tenant = tenant
      arn    = var.tenant_exporter_role_arns[tenant]
    }
  ]
  # Identical to panasa_providers_aws.trust_audit_s3.iam_policies(): one principal stays a plain
  # string; with tenant exporters every writer is named explicitly (never a wildcard).
  exporter_principals = length(local.tenant_exporters) == 0 ? jsonencode(var.exporter_role_arn) : jsonencode(concat([var.exporter_role_arn], [for e in local.tenant_exporters : e.arn]))
  tenant_exporter_statements = join("", [
    for e in local.tenant_exporters : "${jsonencode({
      Sid       = e.sid
      Effect    = "Allow"
      Principal = { AWS = e.arn }
      Action    = ["s3:PutObject", "s3:PutObjectRetention", "s3:GetObject"]
      Resource  = ["${local.bucket_arn}/${var.key_prefix}${e.tenant}/run-audit.*"]
    })},\n    "
  ])
  account    = data.aws_caller_identity.current.account_id
  partition  = data.aws_partition.current.partition
  bucket_arn = "arn:${local.partition}:s3:::${var.bucket_name}"
}

check "separate_accounts" {
  assert {
    condition     = local.account != var.workload_account_id
    error_message = "The audit bucket must be in a different account from the workloads."
  }
}

resource "aws_kms_key" "audit" {
  description             = "Panasa ${var.environment} audit evidence (logging account)"
  enable_key_rotation     = true
  deletion_window_in_days = 30
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = concat([
      {
        Sid       = "KeyAdministration"
        Effect    = "Allow"
        Principal = { AWS = var.key_admin_role_arns }
        Action = [
          "kms:Describe*", "kms:List*", "kms:Get*", "kms:Enable*", "kms:Disable*", "kms:Put*",
          "kms:Update*", "kms:Revoke*", "kms:TagResource", "kms:UntagResource",
          "kms:CreateAlias", "kms:DeleteAlias", "kms:ScheduleKeyDeletion", "kms:CancelKeyDeletion",
        ]
        Resource = "*"
      },
      {
        Sid       = "ExporterEncryptsViaS3"
        Effect    = "Allow"
        Principal = { AWS = var.exporter_role_arn }
        Action    = ["kms:GenerateDataKey", "kms:Decrypt"]
        Resource  = "*"
        Condition = { StringEquals = { "kms:ViaService" = "s3.${data.aws_region.current.region}.amazonaws.com" } }
      },
      {
        Sid       = "VerifierDecryptsViaS3"
        Effect    = "Allow"
        Principal = { AWS = aws_iam_role.verifier.arn }
        Action    = ["kms:Decrypt"]
        Resource  = "*"
        Condition = { StringEquals = { "kms:ViaService" = "s3.${data.aws_region.current.region}.amazonaws.com" } }
      },
      {
        # The alert topic is encrypted with this key; the verifier may use it only via SNS.
        Sid       = "VerifierPublishesAlertsViaSns"
        Effect    = "Allow"
        Principal = { AWS = aws_iam_role.verifier.arn }
        Action    = ["kms:GenerateDataKey", "kms:Decrypt"]
        Resource  = "*"
        Condition = { StringEquals = { "kms:ViaService" = "sns.${data.aws_region.current.region}.amazonaws.com" } }
      },
      {
        Sid       = "MigrationRoleNever"
        Effect    = "Deny"
        Principal = { AWS = "*" }
        Action    = "kms:*"
        Resource  = "*"
        Condition = { ArnEquals = { "aws:PrincipalArn" = var.migration_role_arn } }
      },
      ], length(local.tenant_exporters) == 0 ? [] : [{
        # D16F F7 closure: each tenant exporter may use the key ONLY through S3 for THIS bucket
        # (bucket keys are enabled, so the encryption context is the bucket ARN); prefix
        # confinement is the bucket policy's and the exporter's identity policy's.
        Sid       = "TenantExportersEncryptViaS3"
        Effect    = "Allow"
        Principal = { AWS = [for e in local.tenant_exporters : e.arn] }
        Action    = ["kms:GenerateDataKey", "kms:Decrypt"]
        Resource  = "*"
        Condition = {
          StringEquals = {
            "kms:ViaService"                   = "s3.${data.aws_region.current.region}.amazonaws.com"
            "kms:EncryptionContext:aws:s3:arn" = local.bucket_arn
          }
        }
    }])
  })
  tags = var.tags
}

data "aws_region" "current" {}

resource "aws_s3_bucket" "audit" {
  bucket              = var.bucket_name
  object_lock_enabled = true
  force_destroy       = false
  tags                = var.tags
}

resource "aws_s3_bucket_ownership_controls" "audit" {
  bucket = aws_s3_bucket.audit.id
  rule {
    object_ownership = "BucketOwnerEnforced"
  }
}

resource "aws_s3_bucket_public_access_block" "audit" {
  bucket                  = aws_s3_bucket.audit.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_versioning" "audit" {
  bucket = aws_s3_bucket.audit.id
  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_object_lock_configuration" "audit" {
  bucket = aws_s3_bucket.audit.id
  rule {
    default_retention {
      mode = "COMPLIANCE"
      days = var.retention_days
    }
  }
  depends_on = [aws_s3_bucket_versioning.audit]
}

resource "aws_s3_bucket_server_side_encryption_configuration" "audit" {
  bucket = aws_s3_bucket.audit.id
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm     = "aws:kms"
      kms_master_key_id = aws_kms_key.audit.arn
    }
    bucket_key_enabled = true
  }
}

resource "aws_s3_bucket_policy" "audit" {
  bucket = aws_s3_bucket.audit.id
  policy = templatefile("${path.module}/bucket_policy.json.tpl", {
    bucket_arn                 = local.bucket_arn
    key_prefix                 = var.key_prefix
    exporter_role_arn          = var.exporter_role_arn
    exporter_principals        = local.exporter_principals
    tenant_exporter_statements = local.tenant_exporter_statements
    migration_role_arn         = var.migration_role_arn
    kms_key_arn                = aws_kms_key.audit.arn
    retention_admin_role_arn   = var.retention_admin_role_arn
  })
  lifecycle {
    precondition {
      # AWS bucket policy limit (measured compactly, as trust_audit_s3.compact_size does)
      condition = length(jsonencode(jsondecode(templatefile("${path.module}/bucket_policy.json.tpl", {
        bucket_arn                 = local.bucket_arn
        key_prefix                 = var.key_prefix
        exporter_role_arn          = var.exporter_role_arn
        exporter_principals        = local.exporter_principals
        tenant_exporter_statements = local.tenant_exporter_statements
        migration_role_arn         = var.migration_role_arn
        kms_key_arn                = aws_kms_key.audit.arn
        retention_admin_role_arn   = var.retention_admin_role_arn
      })))) <= 20480
      error_message = "The evidence bucket policy would exceed 20 KB: shard tenants onto another evidence bucket."
    }
  }
  # Lock, versioning and encryption first: the policy then forbids changing them.
  depends_on = [
    aws_s3_bucket_object_lock_configuration.audit,
    aws_s3_bucket_server_side_encryption_configuration.audit,
    aws_s3_bucket_public_access_block.audit,
  ]
}

# ---------------------------------------------------------------- verifier and alerts

resource "aws_iam_role" "verifier" {
  name = "panasa-${var.environment}-trust-audit-verifier"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "lambda.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })
  tags = var.tags
}

resource "aws_iam_role_policy" "verifier" {
  name = "read-evidence"
  role = aws_iam_role.verifier.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid      = "ReadEvidence"
        Effect   = "Allow"
        Action   = ["s3:GetObject", "s3:GetObjectVersion", "s3:GetObjectRetention"]
        Resource = ["${local.bucket_arn}/${var.key_prefix}*"]
      },
      {
        Sid    = "ListAndCheck"
        Effect = "Allow"
        Action = [
          "s3:ListBucket", "s3:ListBucketVersions", "s3:GetBucketObjectLockConfiguration",
          "s3:GetBucketVersioning", "s3:GetEncryptionConfiguration",
        ]
        Resource = [local.bucket_arn]
      },
      {
        Sid      = "CustomerKey"
        Effect   = "Allow"
        Action   = ["kms:Decrypt"]
        Resource = [aws_kms_key.audit.arn]
      },
      {
        Sid       = "AlertTopicKeyViaSns"
        Effect    = "Allow"
        Action    = ["kms:GenerateDataKey"]
        Resource  = [aws_kms_key.audit.arn]
        Condition = { StringEquals = { "kms:ViaService" = "sns.${data.aws_region.current.region}.amazonaws.com" } }
      },
      {
        Sid      = "PublishAlerts"
        Effect   = "Allow"
        Action   = ["sns:Publish"]
        Resource = [aws_sns_topic.alerts.arn]
      },
      {
        # D16F F7.2: export lag, export failures and reconciliation findings for the
        # evidence alarms (modules/evidence_monitoring); its own namespace only
        Sid       = "PublishVerificationMetrics"
        Effect    = "Allow"
        Action    = ["cloudwatch:PutMetricData"]
        Resource  = ["*"]
        Condition = { StringEquals = { "cloudwatch:namespace" = "Panasa/EvidenceVerification" } }
      },
    ]
  })
}

resource "aws_sns_topic" "alerts" {
  name              = "panasa-${var.environment}-trust-audit-alerts"
  kms_master_key_id = aws_kms_key.audit.arn
  tags              = var.tags
}

output "bucket_name" {
  value = aws_s3_bucket.audit.id
}

output "kms_key_arn" {
  value = aws_kms_key.audit.arn
}

output "verifier_role_arn" {
  value = aws_iam_role.verifier.arn
}

output "alert_topic_arn" {
  value = aws_sns_topic.alerts.arn
}
