# Customer-owned revocation ledger (D16F F7.1, AR-1124-9: F71-D1, F71-D1a). PREPARED, NOT
# APPLIED; mocked tests only. Follows modules/audit_bucket and
# panasa_providers_aws.trust_audit_s3 (separate LOGGING account, COMPLIANCE Object Lock).
#
# Every signed revocation document (key- and record-level, heartbeats and checkpoints) is one
# write-once object:  revocations/<tenant_id>/<sequence:010d>.json
#
# * The bucket lives in the customer's LOGGING account (owner = that account; a check refuses
#   the workload account) with versioning, Object Lock COMPLIANCE default retention
#   (`retention_days`), all public access blocked, bucket-owner-enforced ownership, TLS only and
#   SSE-KMS with a key in this account.
# * WRITE-ONCE: `s3:PutObject` without `If-None-Match` is denied (as modules/artifact_store);
#   ONLY the customer trust-publisher role may put, and only under `revocations/`.
# * NO LOGICAL REPLACEMENT is prevented by the conditional write; a new version under an
#   existing key or a delete marker is additionally DETECTED by the runtime (it lists object
#   versions and fails closed) — Object Lock alone is not relied on. Deleting objects or
#   versions, changing retention/legal hold, lifecycle, lock, versioning, encryption or this
#   policy is denied to everyone but break-glass (and COMPLIANCE retention binds break-glass and
#   the account root too).
# * TENANT-SCOPED READ: each tenant runtime role (WORKLOAD account, cross-account) may list
#   versions only with `s3:prefix` = `revocations/<tenant>/` and read only
#   `revocations/<tenant>/*`; the KMS key decrypts for it only via S3 and only with the
#   encryption context `aws:s3:arn` under its own prefix. S3 Bucket Keys are therefore OFF
#   (with a bucket key the context would be the bucket ARN and per-tenant scoping impossible).
#
# OPERATIONAL IMPLICATIONS OF COMPLIANCE RETENTION (F71-D1a, decide before the first apply):
# * IRREVERSIBLE: no principal (break-glass and root included) can delete or shorten the
#   retention of a locked version before it expires; the bucket cannot be deleted while any
#   locked version exists. A wrong `retention_days` cannot be undone for objects already
#   written (a later change applies to new objects only).
# * COST: storage is billed for every version for at least `retention_days`. Documents are
#   small (KB) and growth is bounded by cumulative checkpoints (F71-D1), so the ledger is cheap;
#   KMS requests are billed per object (no bucket key): a heartbeat per tenant per day plus
#   runtime reads (one GET per new object; LIST per poll) is the main recurring cost.
# * RECOVERY: a mistaken or malicious entry cannot be removed; it is superseded by a later,
#   higher-sequence signed document (revocations only ever ADD; a wrongly revoked key is
#   recovered through the two-party anchor rotation, never by deleting ledger entries). Loss of
#   the KMS key makes the ledger unreadable and every runtime fails closed: the key has a
#   30-day deletion window and only break-glass may schedule deletion.
# * Non-production rehearsal default: 1 day (as modules/audit_bucket, E-4). Production: at
#   least the longest period over which a revocation must remain provable.
#
# Applied by the customer's security-bootstrap role (modules/cicd_roles
# policies/apply_security_bootstrap.json.tpl); the logging pipeline role is denied every ledger
# change. No bucket has been created anywhere.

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
data "aws_region" "current" {}

variable "environment" {
  type = string
}

variable "bucket_name" {
  description = "null: panasa-<env>-revocation-ledger-<logging account>"
  type        = string
  default     = null
}

variable "workload_account_id" {
  type = string
  validation {
    condition     = can(regex("^[0-9]{12}$", var.workload_account_id))
    error_message = "workload_account_id must be a 12-digit account id."
  }
}

variable "trust_publisher_role_arn" {
  description = "The customer's trust-publisher role: the ONLY writer"
  type        = string
  validation {
    condition     = can(regex("^arn:aws:iam::[0-9]{12}:role/[A-Za-z0-9+=,.@_/-]+$", var.trust_publisher_role_arn))
    error_message = "trust_publisher_role_arn must be an IAM role ARN."
  }
}

variable "break_glass_role_arn" {
  description = "Break-glass role in THIS account (the only principal that may change the ledger's controls)"
  type        = string
  validation {
    condition     = can(regex("^arn:aws:iam::[0-9]{12}:role/[A-Za-z0-9+=,.@_/-]+$", var.break_glass_role_arn))
    error_message = "break_glass_role_arn must be an IAM role ARN."
  }
}

variable "key_admin_role_arns" {
  type    = list(string)
  default = []
}

variable "tenant_runtime_role_arns" {
  description = "tenant_id => that tenant's runtime task role (workload account); each reads only its own prefix"
  type        = map(string)
  validation {
    condition = alltrue([
      for t, a in var.tenant_runtime_role_arns :
      can(regex("^[a-z0-9][a-z0-9-]{1,28}$", t)) && can(regex("^arn:aws:iam::[0-9]{12}:role/[A-Za-z0-9+=,.@_/-]+$", a))
    ])
    error_message = "Keys are tenant ids (as modules/tenant_runtime) and values IAM role ARNs."
  }
}

variable "retention_days" {
  description = "COMPLIANCE default retention in days (IRREVERSIBLE per object; see the header). Non-production rehearsal: 1."
  type        = number
  default     = 1
  validation {
    condition     = var.retention_days >= 1 && var.retention_days <= 36500 && floor(var.retention_days) == var.retention_days
    error_message = "retention_days must be a whole number between 1 and 36500."
  }
}

variable "tags" {
  type    = map(string)
  default = {}
}

locals {
  account     = data.aws_caller_identity.current.account_id
  partition   = data.aws_partition.current.partition
  region      = data.aws_region.current.region
  bucket_name = coalesce(var.bucket_name, "panasa-${var.environment}-revocation-ledger-${local.account}")
  bucket_arn  = "arn:${local.partition}:s3:::${local.bucket_name}"
  prefix      = "revocations/"
  # Sid-safe tenant names (Sids are alphanumeric)
  sid = { for t, _ in var.tenant_runtime_role_arns : t => replace(title(replace(t, "-", " ")), " ", "") }
  tenant_statements = flatten([
    for t, role in var.tenant_runtime_role_arns : [
      {
        Sid       = "Tenant${local.sid[t]}ListsOnlyItsOwnPrefix"
        Effect    = "Allow"
        Principal = { AWS = role }
        Action    = ["s3:ListBucket", "s3:ListBucketVersions"]
        Resource  = local.bucket_arn
        Condition = { StringEquals = { "s3:prefix" = "${local.prefix}${t}/" } }
      },
      {
        Sid       = "Tenant${local.sid[t]}ReadsOnlyItsOwnEntries"
        Effect    = "Allow"
        Principal = { AWS = role }
        Action    = ["s3:GetObject", "s3:GetObjectVersion"]
        Resource  = "${local.bucket_arn}/${local.prefix}${t}/*"
      },
    ]
  ])
}

check "separate_accounts" {
  assert {
    condition     = local.account != var.workload_account_id
    error_message = "The revocation ledger must be in the customer's logging account, not the workload account."
  }
}

resource "aws_kms_key" "ledger" {
  description             = "panasa-${var.environment} revocation ledger (logging account; S3 only)"
  enable_key_rotation     = true
  deletion_window_in_days = 30
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = concat(
      [
        {
          Sid       = "KeyAdministrationOnly"
          Effect    = "Allow"
          Principal = { AWS = concat(var.key_admin_role_arns, [var.break_glass_role_arn]) }
          Action = [
            "kms:Describe*", "kms:Get*", "kms:List*", "kms:EnableKeyRotation", "kms:TagResource",
            "kms:UntagResource", "kms:PutKeyPolicy", "kms:CancelKeyDeletion",
          ]
          Resource = "*"
        },
        {
          Sid       = "OnlyBreakGlassDisablesOrDeletesTheKey"
          Effect    = "Allow"
          Principal = { AWS = var.break_glass_role_arn }
          Action    = ["kms:DisableKey", "kms:ScheduleKeyDeletion"]
          Resource  = "*"
        },
        {
          Sid       = "TrustPublisherEncryptsViaS3"
          Effect    = "Allow"
          Principal = { AWS = var.trust_publisher_role_arn }
          Action    = ["kms:Encrypt", "kms:GenerateDataKey", "kms:Decrypt"]
          Resource  = "*"
          Condition = {
            StringEquals = { "kms:ViaService" = "s3.${local.region}.amazonaws.com" }
            StringLike   = { "kms:EncryptionContext:aws:s3:arn" = "${local.bucket_arn}/${local.prefix}*" }
          }
        },
      ],
      [for t, role in var.tenant_runtime_role_arns : {
        Sid       = "Tenant${local.sid[t]}DecryptsOnlyItsOwnEntries"
        Effect    = "Allow"
        Principal = { AWS = role }
        Action    = ["kms:Decrypt"]
        Resource  = "*"
        Condition = {
          StringEquals = { "kms:ViaService" = "s3.${local.region}.amazonaws.com" }
          StringLike   = { "kms:EncryptionContext:aws:s3:arn" = "${local.bucket_arn}/${local.prefix}${t}/*" }
        }
      }],
    )
  })
  tags = merge(var.tags, { "panasa:purpose" = "revocation-ledger" })
}

resource "aws_s3_bucket" "ledger" {
  bucket              = local.bucket_name
  object_lock_enabled = true
  force_destroy       = false
  tags                = merge(var.tags, { "panasa:purpose" = "revocation-ledger" })

  lifecycle {
    prevent_destroy = true
  }
}

resource "aws_s3_bucket_ownership_controls" "ledger" {
  bucket = aws_s3_bucket.ledger.id
  rule {
    object_ownership = "BucketOwnerEnforced"
  }
}

resource "aws_s3_bucket_public_access_block" "ledger" {
  bucket                  = aws_s3_bucket.ledger.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_versioning" "ledger" {
  bucket = aws_s3_bucket.ledger.id
  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_object_lock_configuration" "ledger" {
  bucket = aws_s3_bucket.ledger.id
  rule {
    default_retention {
      mode = "COMPLIANCE"
      days = var.retention_days
    }
  }
  depends_on = [aws_s3_bucket_versioning.ledger]
}

resource "aws_s3_bucket_server_side_encryption_configuration" "ledger" {
  bucket = aws_s3_bucket.ledger.id
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm     = "aws:kms"
      kms_master_key_id = aws_kms_key.ledger.arn
    }
    # OFF on purpose: per-tenant KMS scoping needs the object ARN as encryption context.
    bucket_key_enabled = false
  }
}

resource "aws_s3_bucket_policy" "ledger" {
  bucket = aws_s3_bucket.ledger.id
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
          Sid       = "WriteOnce"
          Effect    = "Deny"
          Principal = "*"
          Action    = "s3:PutObject"
          Resource  = "${local.bucket_arn}/*"
          Condition = { Null = { "s3:if-none-match" = "true" } }
        },
        {
          Sid       = "OnlyTheTrustPublisherWrites"
          Effect    = "Deny"
          Principal = "*"
          Action    = "s3:PutObject"
          Resource  = "${local.bucket_arn}/*"
          Condition = { ArnNotEquals = { "aws:PrincipalArn" = var.trust_publisher_role_arn } }
        },
        {
          Sid         = "WritesOnlyUnderRevocations"
          Effect      = "Deny"
          Principal   = "*"
          Action      = "s3:PutObject"
          NotResource = "${local.bucket_arn}/${local.prefix}*"
        },
        {
          Sid       = "LedgerKeyOnly"
          Effect    = "Deny"
          Principal = "*"
          Action    = "s3:PutObject"
          Resource  = "${local.bucket_arn}/*"
          Condition = { StringNotEquals = { "s3:x-amz-server-side-encryption-aws-kms-key-id" = aws_kms_key.ledger.arn } }
        },
        {
          Sid       = "TrustPublisherCrossAccount"
          Effect    = "Allow"
          Principal = { AWS = var.trust_publisher_role_arn }
          Action    = ["s3:PutObject", "s3:GetObject", "s3:GetObjectVersion"]
          Resource  = "${local.bucket_arn}/${local.prefix}*"
        },
        {
          # The publisher re-reads and verifies every entry before reporting a revocation complete
          Sid       = "TrustPublisherListsTheLedger"
          Effect    = "Allow"
          Principal = { AWS = var.trust_publisher_role_arn }
          Action    = ["s3:ListBucket", "s3:ListBucketVersions"]
          Resource  = local.bucket_arn
          Condition = { StringLike = { "s3:prefix" = "${local.prefix}*" } }
        },
        {
          # The runtimes' start-up preflight (Object Lock, versioning, SSE-KMS): read-only
          Sid       = "ReadersCheckTheLedgerSafetySettings"
          Effect    = "Allow"
          Principal = { AWS = concat([var.trust_publisher_role_arn], values(var.tenant_runtime_role_arns)) }
          Action    = ["s3:GetBucketObjectLockConfiguration", "s3:GetBucketVersioning", "s3:GetEncryptionConfiguration"]
          Resource  = local.bucket_arn
        },
        {
          Sid       = "ProtectTheLedger"
          Effect    = "Deny"
          Principal = "*"
          Action = [
            "s3:DeleteObject", "s3:DeleteObjectVersion", "s3:PutObjectRetention",
            "s3:BypassGovernanceRetention", "s3:PutObjectLegalHold", "s3:PutLifecycleConfiguration",
            "s3:PutBucketObjectLockConfiguration", "s3:PutBucketVersioning", "s3:PutEncryptionConfiguration",
            "s3:PutBucketPolicy", "s3:DeleteBucketPolicy", "s3:DeleteBucket", "s3:PutReplicationConfiguration",
            "s3:PutBucketOwnershipControls", "s3:PutBucketPublicAccessBlock",
          ]
          Resource  = [local.bucket_arn, "${local.bucket_arn}/*"]
          Condition = { ArnNotEquals = { "aws:PrincipalArn" = var.break_glass_role_arn } }
        },
      ],
      local.tenant_statements,
    )
  })
  # Lock, versioning, encryption and public-access block first: the policy then forbids changing them.
  depends_on = [
    aws_s3_bucket_object_lock_configuration.ledger,
    aws_s3_bucket_server_side_encryption_configuration.ledger,
    aws_s3_bucket_public_access_block.ledger,
    aws_s3_bucket_ownership_controls.ledger,
  ]
}

output "bucket_name" {
  value = aws_s3_bucket.ledger.id
}

output "bucket_owner" {
  description = "The logging account (runtimes send it as ExpectedBucketOwner)"
  value       = local.account
}

output "kms_key_arn" {
  value = aws_kms_key.ledger.arn
}

output "object_key_layout" {
  value = "${local.prefix}<tenant_id>/<sequence:010d>.json"
}

output "bucket_policy_json" {
  value = aws_s3_bucket_policy.ledger.policy
}
