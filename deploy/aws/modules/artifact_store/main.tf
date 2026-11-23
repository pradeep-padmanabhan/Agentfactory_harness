# Published agent artifacts for the shared tenant runtimes (D16F-F2-R3; D-R3-1..6, AR-1120-1;
# D16F-R3-R1, AR-1123-1). Panasa NON-PRODUCTION only. PREPARED, NOT APPLIED.
#
# - One bucket per environment: Object Lock with a GOVERNANCE default retention (D-R3-4;
#   COMPLIANCE and long-term retention need a separate decision), versioning, bucket-owner-
#   enforced ownership, all public access blocked, TLS only.
# - One customer-managed KMS key PER TENANT (D-R3-3). The key policy delegates use to IAM only for
#   the exact role-name patterns (the Factory publisher, that tenant's runtime), only via S3 and
#   only with the tenant's encryption context (panasa-tenant=<tenant>), so one tenant's grant can
#   never decrypt another tenant's artifacts. Runtime roles are created later by the tenant
#   stacks, so they are matched by name (aws:PrincipalArn) instead of named as principals.
# - The bucket policy refuses: plain HTTP; a PUT outside a tenant prefix; a PUT under a tenant
#   prefix that is not encrypted with THAT tenant's key or is not write-once (If-None-Match);
#   any access by the publisher or a runtime that does not come through the S3 gateway endpoint;
#   and, for everyone but the break-glass role, deleting versions, bypassing governance or
#   changing lock, versioning, encryption, lifecycle or the policy itself.
# - Task policies (outputs) mirror panasa_providers_aws.artifact_store.iam_policies (a
#   providers-aws test keeps them in sync): the publisher writes once under the tenant prefixes;
#   a runtime reads only its own tenant's prefix. Neither can delete, list or bypass retention.
# Object Lock protects stored bytes; it AUTHORISES NOTHING (activation needs the customer-signed
# record verified by the Harness). No token, key or credential is ever stored here (D-R3-6).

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
data "aws_region" "current" {}
data "aws_partition" "current" {}

variable "environment" {
  type = string
}

variable "tenants" {
  description = "Tenants whose artifacts this bucket holds (one KMS key each)"
  type        = list(string)
  validation {
    condition = length(var.tenants) > 0 && alltrue([
      for t in var.tenants : can(regex("^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$", t)) && t != ".."
    ])
    error_message = "tenants must be a non-empty list of safe tenant identifiers."
  }
}

variable "publisher_role_name" {
  description = "Task role of the Factory publisher (deterministic name)"
  type        = string
}

variable "runtime_role_name_prefix" {
  description = "Tenant runtime task roles are <prefix><tenant>-task (modules/tenant_runtime)"
  type        = string
}

variable "key_admin_role_arns" {
  type = list(string)
}

variable "break_glass_role_arn" {
  description = "The only principal that may change retention controls or bypass governance"
  type        = string
}

variable "s3_gateway_endpoint_id" {
  description = "The publisher and the runtimes reach the bucket only through this endpoint"
  type        = string
}

variable "retention_days" {
  description = "GOVERNANCE default retention (artifact retention; audit retention is separate)"
  type        = number
  default     = 30
  validation {
    condition     = var.retention_days >= 1 && var.retention_days <= 3650 && floor(var.retention_days) == var.retention_days
    error_message = "retention_days must be a whole number of days between 1 and 3650."
  }
}

variable "tags" {
  type    = map(string)
  default = {}
}

locals {
  account      = data.aws_caller_identity.current.account_id
  region       = data.aws_region.current.region
  partition    = data.aws_partition.current.partition
  bucket       = "panasa-${var.environment}-artifacts-${local.account}"
  bucket_arn   = "arn:${local.partition}:s3:::${local.bucket}"
  root         = "arn:${local.partition}:iam::${local.account}:root"
  publisher    = "arn:${local.partition}:iam::${local.account}:role/${var.publisher_role_name}"
  runtime_arns = { for t in var.tenants : t => "arn:${local.partition}:iam::${local.account}:role/${var.runtime_role_name_prefix}${t}-task" }
  via_s3       = "s3.${local.region}.amazonaws.com"
  prefixes     = { for t in var.tenants : t => "${local.bucket_arn}/tenants/${t}/*" }
}

resource "aws_kms_key" "tenant" {
  for_each                = toset(var.tenants)
  description             = "Panasa ${var.environment} published artifacts of tenant ${each.value}"
  enable_key_rotation     = true
  deletion_window_in_days = 30
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "Administration"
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
        Sid       = "PublisherEncryptsThisTenantViaS3"
        Effect    = "Allow"
        Principal = { AWS = local.root }
        Action    = ["kms:GenerateDataKey", "kms:Decrypt"]
        Resource  = "*"
        Condition = {
          ArnEquals    = { "aws:PrincipalArn" = local.publisher }
          StringEquals = { "kms:ViaService" = local.via_s3, "kms:EncryptionContext:panasa-tenant" = each.value }
        }
      },
      {
        Sid       = "ThisTenantsRuntimeDecryptsViaS3"
        Effect    = "Allow"
        Principal = { AWS = local.root }
        Action    = ["kms:Decrypt"]
        Resource  = "*"
        Condition = {
          ArnEquals    = { "aws:PrincipalArn" = local.runtime_arns[each.value] }
          StringEquals = { "kms:ViaService" = local.via_s3, "kms:EncryptionContext:panasa-tenant" = each.value }
        }
      },
    ]
  })
  tags = merge(var.tags, { "panasa:tenant" = each.value })
}

resource "aws_kms_alias" "tenant" {
  for_each      = toset(var.tenants)
  name          = "alias/panasa-${var.environment}-artifacts-${each.value}"
  target_key_id = aws_kms_key.tenant[each.value].key_id
}

resource "aws_s3_bucket" "artifacts" {
  bucket              = local.bucket
  object_lock_enabled = true
  force_destroy       = false
  tags                = var.tags
}

resource "aws_s3_bucket_ownership_controls" "artifacts" {
  bucket = aws_s3_bucket.artifacts.id
  rule {
    object_ownership = "BucketOwnerEnforced"
  }
}

resource "aws_s3_bucket_public_access_block" "artifacts" {
  bucket                  = aws_s3_bucket.artifacts.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_versioning" "artifacts" {
  bucket = aws_s3_bucket.artifacts.id
  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_object_lock_configuration" "artifacts" {
  bucket = aws_s3_bucket.artifacts.id
  rule {
    default_retention {
      mode = "GOVERNANCE"
      days = var.retention_days
    }
  }
  depends_on = [aws_s3_bucket_versioning.artifacts]
}

resource "aws_s3_bucket_server_side_encryption_configuration" "artifacts" {
  bucket = aws_s3_bucket.artifacts.id
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "aws:kms" # every object names its TENANT's key (enforced below)
    }
    bucket_key_enabled = true
  }
}

resource "aws_s3_bucket_policy" "artifacts" {
  bucket = aws_s3_bucket.artifacts.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = concat(
      [
        {
          Sid       = "TlsOnly"
          Effect    = "Deny"
          Principal = "*"
          Action    = "s3:*"
          Resource  = [local.bucket_arn, "${local.bucket_arn}/*"]
          Condition = { Bool = { "aws:SecureTransport" = "false" } }
        },
        {
          Sid         = "WritesOnlyUnderTenantPrefixes"
          Effect      = "Deny"
          Principal   = "*"
          Action      = "s3:PutObject"
          NotResource = values(local.prefixes)
        },
        {
          Sid       = "WriteOnce"
          Effect    = "Deny"
          Principal = "*"
          Action    = "s3:PutObject"
          Resource  = "${local.bucket_arn}/*"
          Condition = { Null = { "s3:if-none-match" = "true" } }
        },
        {
          Sid       = "PublisherAndRuntimesOnlyThroughTheEndpoint"
          Effect    = "Deny"
          Principal = "*"
          Action    = ["s3:GetObject", "s3:GetObjectVersion", "s3:PutObject"]
          Resource  = "${local.bucket_arn}/*"
          Condition = {
            ArnEquals       = { "aws:PrincipalArn" = concat([local.publisher], values(local.runtime_arns)) }
            StringNotEquals = { "aws:SourceVpce" = var.s3_gateway_endpoint_id }
          }
        },
        {
          Sid       = "ProtectRetention"
          Effect    = "Deny"
          Principal = "*"
          Action = [
            "s3:DeleteObject", "s3:DeleteObjectVersion", "s3:BypassGovernanceRetention",
            "s3:PutObjectLegalHold", "s3:PutBucketObjectLockConfiguration", "s3:PutBucketVersioning",
            "s3:PutBucketPolicy", "s3:DeleteBucketPolicy", "s3:PutEncryptionConfiguration",
            "s3:PutLifecycleConfiguration",
          ]
          Resource  = [local.bucket_arn, "${local.bucket_arn}/*"]
          Condition = { ArnNotEquals = { "aws:PrincipalArn" = var.break_glass_role_arn } }
        },
      ],
      [
        for t in var.tenants : {
          Sid       = "TenantKeyOnly${replace(title(replace(t, "/[^A-Za-z0-9]/", " ")), " ", "")}"
          Effect    = "Deny"
          Principal = "*"
          Action    = "s3:PutObject"
          Resource  = local.prefixes[t]
          Condition = {
            StringNotEquals = {
              "s3:x-amz-server-side-encryption-aws-kms-key-id" = aws_kms_key.tenant[t].arn
            }
          }
        }
      ],
    )
  })
  depends_on = [aws_s3_bucket_public_access_block.artifacts]
}

output "bucket_name" {
  value = aws_s3_bucket.artifacts.id
}

output "tenant_kms_key_arns" {
  description = "Tenant -> its own artifact key (the Factory's PANASA_FACTORY_ARTIFACT_KMS_KEYS)"
  value       = { for t in var.tenants : t => aws_kms_key.tenant[t].arn }
}

locals {
  # preflight (publisher and runtime) reads these bucket settings: read-only, this bucket only
  # (D16F F5 finding: missing in R3, so every first publish or pull would have been denied)
  bucket_settings_statement = {
    Sid       = "ReadBucketSafetySettings"
    Effect    = "Allow"
    Action    = ["s3:GetBucketObjectLockConfiguration", "s3:GetBucketVersioning", "s3:GetEncryptionConfiguration"]
    Resource  = local.bucket_arn
    Condition = { StringEquals = { "s3:ResourceAccount" = local.account } }
  }
}

# Least-privilege task policies (attach to the task roles). Mirror
# panasa_providers_aws.artifact_store.iam_policies(...) per tenant.
output "publisher_task_policy_json" {
  value = jsonencode({
    Version = "2012-10-17"
    Statement = concat(
      [
        {
          # GetObject is NOT here: the encryption condition key exists only on uploads, so a
          # GET under this statement would never match (D16F F5 finding)
          Sid      = "PublishTenantArtifacts"
          Effect   = "Allow"
          Action   = ["s3:PutObject", "s3:PutObjectRetention"]
          Resource = values(local.prefixes)
          Condition = {
            StringEquals = { "s3:x-amz-server-side-encryption" = "aws:kms", "s3:ResourceAccount" = local.account }
          }
        },
        {
          Sid       = "ReadOwnPublishedArtifacts" # the write-once idempotency check
          Effect    = "Allow"
          Action    = "s3:GetObject"
          Resource  = values(local.prefixes)
          Condition = { StringEquals = { "s3:ResourceAccount" = local.account } }
        },
        local.bucket_settings_statement,
        {
          Sid      = "NeverWeakenImmutability"
          Effect   = "Deny"
          Action   = ["s3:DeleteObject", "s3:DeleteObjectVersion", "s3:BypassGovernanceRetention", "s3:PutObjectLegalHold"]
          Resource = "${local.bucket_arn}/*"
        },
      ],
      [
        for t in var.tenants : {
          Sid       = "EncryptWithTenantKey${replace(title(replace(t, "/[^A-Za-z0-9]/", " ")), " ", "")}"
          Effect    = "Allow"
          Action    = ["kms:GenerateDataKey", "kms:Decrypt"]
          Resource  = aws_kms_key.tenant[t].arn
          Condition = { StringEquals = { "kms:EncryptionContext:panasa-tenant" = t } }
        }
      ],
    )
  })
}

output "runtime_task_policy_json" {
  description = "Tenant -> the read-only policy for that tenant's runtime task role"
  value = {
    for t in var.tenants : t => jsonencode({
      Version = "2012-10-17"
      Statement = [
        local.bucket_settings_statement,
        {
          Sid       = "ReadTenantArtifacts"
          Effect    = "Allow"
          Action    = ["s3:GetObject", "s3:GetObjectVersion"]
          Resource  = local.prefixes[t]
          Condition = { StringEquals = { "s3:ResourceAccount" = local.account } }
        },
        {
          Sid       = "DecryptWithTenantKey"
          Effect    = "Allow"
          Action    = "kms:Decrypt"
          Resource  = aws_kms_key.tenant[t].arn
          Condition = { StringEquals = { "kms:EncryptionContext:panasa-tenant" = t } }
        },
        {
          Sid      = "NeverWeakenImmutability"
          Effect   = "Deny"
          Action   = ["s3:DeleteObject", "s3:DeleteObjectVersion", "s3:BypassGovernanceRetention", "s3:PutObject", "s3:ListBucket"]
          Resource = [local.bucket_arn, "${local.bucket_arn}/*"]
        },
      ]
    })
  }
}
