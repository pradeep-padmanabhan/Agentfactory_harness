# Private ClamAV signature mirror storage (D16E G4 / F-C2-1). PREPARED, NOT APPLIED.
#
# Holds signature files written once by the acquisition job and signed manifests
# (panasa_providers_aws.clamav_signatures). The scanner reads through the S3 gateway endpoint
# only and verifies the manifest with a PINNED public key; neither the scanner nor any
# application container has internet egress. The 14-day freshness ceiling is enforced in
# code and unchanged.
#
# Not included yet (recorded as AWS prerequisites): the acquisition task definition and its
# image (pinned cvdupdate, W8), its EventBridge schedule, and the dedicated egress-only
# acquisition subnet behind an allowlisting proxy/firewall.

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

variable "environment" {
  type = string
}

variable "key_admin_role_arns" {
  type = list(string)
}

variable "break_glass_role_arn" {
  type = string
}

variable "s3_gateway_endpoint_id" {
  description = "The scanner VPC's S3 gateway endpoint (scanner reads only through it)"
  type        = string
}

variable "acquisition_role_arn" {
  description = "Role of the acquisition task (deterministic name; created with the task)"
  type        = string
}

variable "scanner_role_arn" {
  type = string
}

variable "retention_days" {
  type    = number
  default = 30
}

variable "tags" {
  type    = map(string)
  default = {}
}

locals {
  account = data.aws_caller_identity.current.account_id
  region  = data.aws_region.current.region
  bucket  = "panasa-${var.environment}-clamav-mirror-${local.account}"
  prefix  = "clamav-signatures/"
}

resource "aws_kms_key" "bucket" {
  description         = "ClamAV mirror bucket (${var.environment})"
  enable_key_rotation = true
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "Administration"
        Effect    = "Allow"
        Principal = { AWS = var.key_admin_role_arns }
        Action    = ["kms:Describe*", "kms:List*", "kms:Get*", "kms:Enable*", "kms:Disable*", "kms:Put*", "kms:Update*", "kms:Revoke*", "kms:TagResource", "kms:UntagResource", "kms:ScheduleKeyDeletion", "kms:CancelKeyDeletion"]
        Resource  = "*"
      },
      {
        Sid       = "UseViaS3"
        Effect    = "Allow"
        Principal = { AWS = [var.acquisition_role_arn, var.scanner_role_arn] }
        Action    = ["kms:Decrypt", "kms:GenerateDataKey"]
        Resource  = "*"
        Condition = { StringEquals = { "kms:ViaService" = "s3.${local.region}.amazonaws.com" } }
      },
    ]
  })
  tags = var.tags
}

resource "aws_kms_key" "manifest" {
  description              = "ClamAV mirror manifest signing (${var.environment})"
  customer_master_key_spec = "ECC_NIST_P256"
  key_usage                = "SIGN_VERIFY"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "Administration"
        Effect    = "Allow"
        Principal = { AWS = var.key_admin_role_arns }
        Action    = ["kms:Describe*", "kms:List*", "kms:Get*", "kms:Enable*", "kms:Disable*", "kms:Put*", "kms:Update*", "kms:Revoke*", "kms:TagResource", "kms:UntagResource", "kms:ScheduleKeyDeletion", "kms:CancelKeyDeletion"]
        Resource  = "*"
      },
      {
        Sid       = "OnlyTheAcquisitionJobSigns"
        Effect    = "Allow"
        Principal = { AWS = var.acquisition_role_arn }
        Action    = ["kms:Sign"]
        Resource  = "*"
        Condition = { StringEquals = { "kms:SigningAlgorithm" = "ECDSA_SHA_256" } }
      },
    ]
  })
  tags = var.tags
}

resource "aws_s3_bucket" "mirror" {
  bucket              = local.bucket
  object_lock_enabled = true
  tags                = var.tags
}

resource "aws_s3_bucket_versioning" "mirror" {
  bucket = aws_s3_bucket.mirror.id
  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_object_lock_configuration" "mirror" {
  bucket = aws_s3_bucket.mirror.id
  rule {
    default_retention {
      mode = "GOVERNANCE" # non-production; production would use COMPLIANCE (G4 design §6)
      days = var.retention_days
    }
  }
  depends_on = [aws_s3_bucket_versioning.mirror]
}

resource "aws_s3_bucket_server_side_encryption_configuration" "mirror" {
  bucket = aws_s3_bucket.mirror.id
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm     = "aws:kms"
      kms_master_key_id = aws_kms_key.bucket.arn
    }
    bucket_key_enabled = true
  }
}

resource "aws_s3_bucket_public_access_block" "mirror" {
  bucket                  = aws_s3_bucket.mirror.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_ownership_controls" "mirror" {
  bucket = aws_s3_bucket.mirror.id
  rule {
    object_ownership = "BucketOwnerEnforced"
  }
}

resource "aws_s3_bucket_lifecycle_configuration" "mirror" {
  bucket = aws_s3_bucket.mirror.id
  rule {
    id     = "noncurrent-and-multipart"
    status = "Enabled"
    filter {}
    noncurrent_version_expiration {
      noncurrent_days = 90
    }
    abort_incomplete_multipart_upload {
      days_after_initiation = 1
    }
  }
}

resource "aws_s3_bucket_policy" "mirror" {
  bucket = aws_s3_bucket.mirror.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "TlsOnly"
        Effect    = "Deny"
        Principal = "*"
        Action    = "s3:*"
        Resource  = [aws_s3_bucket.mirror.arn, "${aws_s3_bucket.mirror.arn}/*"]
        Condition = { Bool = { "aws:SecureTransport" = "false" } }
      },
      {
        Sid       = "OnlyAcquisitionWrites"
        Effect    = "Deny"
        Principal = "*"
        Action    = "s3:PutObject"
        Resource  = "${aws_s3_bucket.mirror.arn}/*"
        Condition = { ArnNotEquals = { "aws:PrincipalArn" = var.acquisition_role_arn } }
      },
      {
        Sid       = "WriteOnce"
        Effect    = "Deny"
        Principal = "*"
        Action    = "s3:PutObject"
        Resource  = "${aws_s3_bucket.mirror.arn}/*"
        Condition = { Null = { "s3:if-none-match" = "true" } }
      },
      {
        Sid       = "ScannerOnlyThroughItsEndpoint"
        Effect    = "Deny"
        Principal = "*"
        Action    = ["s3:GetObject", "s3:ListBucket"]
        Resource  = [aws_s3_bucket.mirror.arn, "${aws_s3_bucket.mirror.arn}/*"]
        Condition = {
          ArnEquals       = { "aws:PrincipalArn" = var.scanner_role_arn }
          StringNotEquals = { "aws:SourceVpce" = var.s3_gateway_endpoint_id }
        }
      },
      {
        Sid       = "ProtectRetention"
        Effect    = "Deny"
        Principal = "*"
        Action = [
          "s3:DeleteObject", "s3:DeleteObjectVersion", "s3:BypassGovernanceRetention",
          "s3:PutObjectRetention", "s3:PutBucketObjectLockConfiguration", "s3:PutBucketVersioning",
        ]
        Resource  = [aws_s3_bucket.mirror.arn, "${aws_s3_bucket.mirror.arn}/*"]
        Condition = { ArnNotEquals = { "aws:PrincipalArn" = var.break_glass_role_arn } }
      },
    ]
  })
  depends_on = [aws_s3_bucket_object_lock_configuration.mirror, aws_s3_bucket_public_access_block.mirror]
}

output "bucket_name" {
  value = aws_s3_bucket.mirror.id
}

output "manifest_key_arn" {
  value = aws_kms_key.manifest.arn
}

# Least-privilege task policies for the two tasks (attach to their task roles).
output "acquisition_task_policy_json" {
  value = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "WriteOnceUnderPrefix"
        Effect    = "Allow"
        Action    = ["s3:PutObject"]
        Resource  = "${aws_s3_bucket.mirror.arn}/${local.prefix}*"
        Condition = { StringEquals = { "s3:if-none-match" = "*" } }
      },
      {
        Sid      = "ReadUnderPrefix"
        Effect   = "Allow"
        Action   = ["s3:GetObject"]
        Resource = "${aws_s3_bucket.mirror.arn}/${local.prefix}*"
      },
      {
        Sid       = "ListManifests"
        Effect    = "Allow"
        Action    = ["s3:ListBucket"]
        Resource  = aws_s3_bucket.mirror.arn
        Condition = { StringLike = { "s3:prefix" = "${local.prefix}manifests/*" } }
      },
      {
        Sid       = "SignManifests"
        Effect    = "Allow"
        Action    = ["kms:Sign"]
        Resource  = aws_kms_key.manifest.arn
        Condition = { StringEquals = { "kms:SigningAlgorithm" = "ECDSA_SHA_256" } }
      },
      {
        Sid       = "BucketKeyViaS3"
        Effect    = "Allow"
        Action    = ["kms:GenerateDataKey", "kms:Decrypt"]
        Resource  = aws_kms_key.bucket.arn
        Condition = { StringEquals = { "kms:ViaService" = "s3.${local.region}.amazonaws.com" } }
      },
    ]
  })
}

output "scanner_task_policy_json" {
  value = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "ReadThroughEndpoint"
        Effect    = "Allow"
        Action    = ["s3:GetObject"]
        Resource  = "${aws_s3_bucket.mirror.arn}/${local.prefix}*"
        Condition = { StringEquals = { "aws:SourceVpce" = var.s3_gateway_endpoint_id } }
      },
      {
        Sid       = "ListManifestsThroughEndpoint"
        Effect    = "Allow"
        Action    = ["s3:ListBucket"]
        Resource  = aws_s3_bucket.mirror.arn
        Condition = { StringEquals = { "aws:SourceVpce" = var.s3_gateway_endpoint_id }, StringLike = { "s3:prefix" = "${local.prefix}manifests/*" } }
      },
      {
        Sid       = "BucketKeyViaS3"
        Effect    = "Allow"
        Action    = ["kms:Decrypt"]
        Resource  = aws_kms_key.bucket.arn
        Condition = { StringEquals = { "kms:ViaService" = "s3.${local.region}.amazonaws.com" } }
      },
    ]
  })
}
