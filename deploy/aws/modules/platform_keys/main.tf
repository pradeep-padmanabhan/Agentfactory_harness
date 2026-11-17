# Workload-account data keys (D16E W4). PREPARED, NOT APPLIED.
#
# One customer-managed key per purpose; no key is shared across purposes. Key policies name
# the key administrators explicitly (never the account root as a blanket "kms:*" grant to
# every principal) and grant use only through the listed service roles or the AWS service
# that encrypts on their behalf. The K-1 SIGNING keys live in deploy/aws/k1_signing, not here.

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

variable "key_admin_role_arns" {
  description = "Roles that administer (not use) the keys: the platform apply role and a break-glass role"
  type        = list(string)
  validation {
    condition     = length(var.key_admin_role_arns) > 0 && alltrue([for a in var.key_admin_role_arns : !endswith(a, ":root")])
    error_message = "Name explicit key-admin roles; the account root is not an administrator here."
  }
}

variable "deletion_window_days" {
  type    = number
  default = 30
}

variable "tags" {
  type    = map(string)
  default = {}
}

locals {
  account   = data.aws_caller_identity.current.account_id
  partition = data.aws_partition.current.partition
  region    = data.aws_region.current.region
  # purpose => AWS service principal allowed to use the key on behalf of callers (via ViaService)
  purposes = {
    rds     = "rds.${local.region}.amazonaws.com"
    secrets = "secretsmanager.${local.region}.amazonaws.com"
    ecr     = "ecr.${local.region}.amazonaws.com"
    ssm     = "ssm.${local.region}.amazonaws.com"
    sns     = "sns.${local.region}.amazonaws.com"
    s3      = "s3.${local.region}.amazonaws.com"
    logs    = null # CloudWatch Logs uses its own service principal (statement below)
  }
}

resource "aws_kms_key" "this" {
  for_each                = local.purposes
  description             = "Panasa ${var.environment} ${each.key} data key"
  enable_key_rotation     = true
  deletion_window_in_days = var.deletion_window_days
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = concat(
      [
        {
          Sid       = "KeyAdministration"
          Effect    = "Allow"
          Principal = { AWS = var.key_admin_role_arns }
          Action = [
            "kms:Describe*", "kms:List*", "kms:Get*", "kms:Enable*", "kms:Disable*",
            "kms:Put*", "kms:Update*", "kms:Revoke*", "kms:TagResource", "kms:UntagResource",
            "kms:CreateAlias", "kms:DeleteAlias", "kms:CreateGrant",
            "kms:ScheduleKeyDeletion", "kms:CancelKeyDeletion",
          ]
          Resource = "*"
        },
        {
          # Use is delegated to IAM in this account, but only through the purpose's service.
          Sid       = "UseThroughService"
          Effect    = "Allow"
          Principal = { AWS = "arn:${local.partition}:iam::${local.account}:root" }
          Action    = ["kms:Encrypt", "kms:Decrypt", "kms:ReEncrypt*", "kms:GenerateDataKey*", "kms:DescribeKey", "kms:CreateGrant"]
          Resource  = "*"
          Condition = {
            StringEquals = merge(
              { "kms:CallerAccount" = local.account },
              each.value == null ? {} : { "kms:ViaService" = each.value },
            )
          }
        },
      ],
      each.key == "logs" ? [{
        Sid       = "CloudWatchLogs"
        Effect    = "Allow"
        Principal = { Service = "logs.${local.region}.amazonaws.com" }
        Action    = ["kms:Encrypt", "kms:Decrypt", "kms:ReEncrypt*", "kms:GenerateDataKey*", "kms:Describe*"]
        Resource  = "*"
        Condition = {
          ArnLike = { "kms:EncryptionContext:aws:logs:arn" = "arn:${local.partition}:logs:${local.region}:${local.account}:log-group:/panasa/${var.environment}/*" }
        }
      }] : [],
    )
  })
  tags = merge(var.tags, { "panasa:key-purpose" = each.key })
}

resource "aws_kms_alias" "this" {
  for_each      = aws_kms_key.this
  name          = "alias/panasa-${var.environment}-${each.key}"
  target_key_id = each.value.key_id
}

output "key_arns" {
  value = { for k, v in aws_kms_key.this : k => v.arn }
}
