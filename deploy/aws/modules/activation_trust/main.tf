# Customer-signed activation trust for the tenant runtimes (D16F F6 AR-1124-1, F7 AR-1124-5).
# Moved from environments/nonprod/platform/activation.tf in F7 (moved blocks there) so it can be
# tested on its own.
#
# * The ACTIVATION TABLE: signed activation records. Written ONLY by the customer's approval
#   system role; everyone else (the Factory and the runtimes included) is denied every write by
#   the table's resource policy. Tenant runtimes read their own partition only.
#   Encryption (F7-D1): the AWS-managed DynamoDB key by default (approved for Panasa
#   non-production); a customer-managed key when one is supplied or created here (a DEDICATED
#   key, never one of the platform's service-bound keys); `require_customer_managed_keys`
#   refuses a plan without one. Encryption protects records at rest only: an activation is
#   AUTHORISED by the customer's signature and the writer-only policy, not by encryption.
# * Per tenant, two customer-written secrets (PUBLIC information, values never in Terraform):
#   - activation-trust-anchors: the customer's verification keys (digest pinned by the deployer
#     in the tenant runtime: changing trust needs both parties);
#   - trust-revocations (F7-D3): the customer-signed revocation document the running runtime
#     polls; it can only REMOVE trust.
#   Values are written only by the customer trust-publisher role; policy and lifecycle changes
#   only by break-glass.
# * Break-glass (AR-1124-5; F7.1 F71-D6): the conditions depend on `break_glass_mechanism`:
#   - "iam_user_mfa": an IAM user assumes the role with an MFA serial; every break-glass write
#     here requires MFA no older than `break_glass_max_session_seconds` (the MFA keys are present
#     on such sessions).
#   - "identity_center": IAM Identity Center / SAML sessions carry NO `aws:MultiFactorAuth*` keys,
#     so those conditions would lock break-glass out entirely (finding C7). Instead every write
#     requires an ATTRIBUTABLE identity: `aws:SourceIdentity` set, or the principal tag
#     `break_glass_identity_tag_key` (Identity Center "attributes for access control", e.g. the
#     user name). MFA is enforced in the identity provider, and the session duration
#     (<= break_glass_max_session_seconds) in the customer's permission set: neither can be
#     checked from a resource policy (customer evidence required).
#   Every assumption of the break-glass role raises an alarm (audited) in both modes. The
#   role's own trust policy is the customer's and must match.
# * Trust resource policies (F7.1 F71-D7): `trust_resource_policies_managed_by` =
#   "security_bootstrap" leaves the table and secret resource policies to the customer's
#   security-bootstrap role (modules/cicd_roles policies/apply_security_bootstrap.json.tpl):
#   the workload pipeline is denied every resource-policy change on these resources. The
#   documents are in the outputs `table_policy_json` / `secret_policy_json`.
# * Retired (F7.1 F71-D1b): the per-tenant `trust-revocations` secrets are FROZEN. The runtime
#   reads only the revocation ledger (modules/revocation_ledger); nothing reads these secrets and
#   the platform no longer publishes them. They are kept (prevent_destroy) so that a rollback
#   can never restore an older document as an authority.
# * Deletion protection: the table and the secrets carry `prevent_destroy`, so an accidental
#   replacement or removal fails at PLAN time (not midway through apply). Decommissioned tenants
#   keep their secrets (`decommissioned_tenants`) until the documented break-glass removal.
#
# Mocked tests only; nothing applied. Real IAM/KMS evaluation is separately gated.

terraform {
  required_version = ">= 1.6"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 6.0"
    }
  }
}

variable "environment" {
  type = string
}

variable "tenants" {
  description = "Active tenants (their runtimes read their own anchors and revocations)"
  type        = list(string)
}

variable "decommissioned_tenants" {
  description = "Tenants being decommissioned: secrets RETAINED (no runtime reads them) until break-glass removal"
  type        = list(string)
  default     = []
  validation {
    condition     = length(setintersection(toset(var.decommissioned_tenants), toset(var.tenants))) == 0
    error_message = "A tenant is either active or decommissioned, not both."
  }
}

variable "secrets_kms_key_arn" {
  type = string
}

variable "activation_writer_role_arn" {
  description = "The customer approval system's role (writes signed activation records)"
  type        = string
  validation {
    condition     = can(regex("^arn:aws:iam::[0-9]{12}:role/[A-Za-z0-9+=,.@_/-]+$", var.activation_writer_role_arn))
    error_message = "activation_writer_role_arn must be an IAM role ARN."
  }
}

variable "trust_publisher_role_arn" {
  description = "The customer's trust-publisher role (writes anchor and revocation documents)"
  type        = string
  validation {
    condition     = can(regex("^arn:aws:iam::[0-9]{12}:role/[A-Za-z0-9+=,.@_/-]+$", var.trust_publisher_role_arn))
    error_message = "trust_publisher_role_arn must be an IAM role ARN."
  }
}

variable "break_glass_role_arn" {
  type = string
  validation {
    condition     = can(regex("^arn:aws:iam::[0-9]{12}:role/[A-Za-z0-9+=,.@_/-]+$", var.break_glass_role_arn))
    error_message = "break_glass_role_arn must be an IAM role ARN."
  }
}

variable "break_glass_max_session_seconds" {
  description = "Break-glass writes need MFA authenticated no longer ago than this (time-limited)"
  type        = number
  default     = 3600
  validation {
    condition     = var.break_glass_max_session_seconds >= 900 && var.break_glass_max_session_seconds <= 3600
    error_message = "break_glass_max_session_seconds must be between 900 and 3600."
  }
}

variable "break_glass_mechanism" {
  description = "F71-D6: how break-glass sessions are obtained: iam_user_mfa (MFA-age conditions) or identity_center (attributable identity; MFA and session length enforced by the customer's IdP / permission set)"
  type        = string
  validation {
    condition     = contains(["iam_user_mfa", "identity_center"], var.break_glass_mechanism)
    error_message = "break_glass_mechanism must be iam_user_mfa or identity_center."
  }
}

variable "break_glass_identity_tag_key" {
  description = "identity_center: principal tag (Identity Center attribute for access control) that identifies the person; aws:SourceIdentity is accepted instead"
  type        = string
  default     = "PanasaBreakGlassOperator"
  validation {
    condition     = can(regex("^[A-Za-z0-9_.:/=+@-]{1,128}$", var.break_glass_identity_tag_key))
    error_message = "break_glass_identity_tag_key must be a valid IAM tag key."
  }
}

variable "trust_resource_policies_managed_by" {
  description = "F71-D7: this_stack (module creates the table/secret resource policies) or security_bootstrap (the customer's security-bootstrap role applies the output documents)"
  type        = string
  default     = "this_stack"
  validation {
    condition     = contains(["this_stack", "security_bootstrap"], var.trust_resource_policies_managed_by)
    error_message = "trust_resource_policies_managed_by must be this_stack or security_bootstrap."
  }
}

variable "alarm_topic_arn" {
  description = "Where break-glass role assumptions are reported (required: break-glass is audited)"
  type        = string
  validation {
    condition     = can(regex("^arn:aws:sns:[a-z0-9-]+:[0-9]{12}:[A-Za-z0-9_-]+$", var.alarm_topic_arn))
    error_message = "alarm_topic_arn must be an SNS topic ARN."
  }
}

variable "activation_table_kms_key_arn" {
  description = "F7-D1: a customer-managed key for the activation table (null: AWS-managed key, or the key created here)"
  type        = string
  default     = null
}

variable "create_activation_table_key" {
  description = "F7-D1: create a DEDICATED customer-managed key for the activation table"
  type        = bool
  default     = false
}

variable "require_customer_managed_keys" {
  description = "F7-D1 enterprise enforcement: refuse a plan whose activation table would use the AWS-managed key"
  type        = bool
  default     = false
}

variable "key_admin_role_arns" {
  description = "Administrators of the created key (break-glass is always added)"
  type        = list(string)
  default     = []
}

variable "tenant_runtime_role_arn_pattern" {
  description = "Tenant runtime task roles allowed to decrypt via DynamoDB with the created key (e.g. arn:aws:iam::<acct>:role/panasa-<env>-rt-tenant-*)"
  type        = string
  default     = null
}

data "aws_caller_identity" "current" {}
data "aws_region" "current" {}

locals {
  table_name    = "panasa-${var.environment}-activations"
  all_tenants   = toset(concat(var.tenants, var.decommissioned_tenants))
  table_key_arn = var.activation_table_kms_key_arn != null ? var.activation_table_kms_key_arn : (var.create_activation_table_key ? aws_kms_key.activation_table[0].arn : null)
  # Break-glass is restricted (only these statements' exceptions), conditioned per mechanism
  # (F71-D6) and audited (alarm on assumption). iam_user_mfa: two statements because IAM ANDs
  # conditions in one statement. identity_center: one statement, denied when BOTH the source
  # identity and the identity tag are absent (no MFA keys: absent on federated sessions).
  break_glass_time_limits = var.break_glass_mechanism == "iam_user_mfa" ? [
    {
      Sid       = "BreakGlassNeedsMfa"
      Condition = { ArnEquals = { "aws:PrincipalArn" = var.break_glass_role_arn }, BoolIfExists = { "aws:MultiFactorAuthPresent" = "false" } }
    },
    {
      Sid       = "BreakGlassSessionIsTimeLimited"
      Condition = { ArnEquals = { "aws:PrincipalArn" = var.break_glass_role_arn }, NumericGreaterThanIfExists = { "aws:MultiFactorAuthAge" = tostring(var.break_glass_max_session_seconds) } }
    },
    ] : [
    {
      Sid = "BreakGlassNeedsAnAttributableIdentity"
      Condition = {
        ArnEquals = { "aws:PrincipalArn" = var.break_glass_role_arn }
        Null = {
          "aws:SourceIdentity"                                   = "true"
          "aws:PrincipalTag/${var.break_glass_identity_tag_key}" = "true"
        }
      }
    },
  ]
  manage_policies = var.trust_resource_policies_managed_by == "this_stack"
  secret_write_actions = [
    "secretsmanager:PutSecretValue", "secretsmanager:UpdateSecret",
    "secretsmanager:UpdateSecretVersionStage", "secretsmanager:RotateSecret",
    "secretsmanager:CancelRotateSecret",
  ]
  secret_lifecycle_actions = [
    "secretsmanager:PutResourcePolicy", "secretsmanager:DeleteResourcePolicy",
    "secretsmanager:DeleteSecret", "secretsmanager:RestoreSecret",
    "secretsmanager:ReplicateSecretToRegions", "secretsmanager:RemoveRegionsFromReplication",
  ]
  table_write_actions = [
    "dynamodb:PutItem", "dynamodb:UpdateItem", "dynamodb:DeleteItem",
    "dynamodb:BatchWriteItem", "dynamodb:ConditionCheckItem",
  ]
  secret_policy = jsonencode({
    Version = "2012-10-17"
    Statement = concat(
      [
        {
          Sid       = "OnlyTheCustomerTrustPublisherChangesTheDocument"
          Effect    = "Deny"
          Principal = "*"
          Action    = local.secret_write_actions
          Resource  = "*"
          Condition = { ArnNotEquals = { "aws:PrincipalArn" = [var.trust_publisher_role_arn, var.break_glass_role_arn] } }
        },
        {
          Sid       = "PolicyAndLifecycleOnlyByBreakGlass"
          Effect    = "Deny"
          Principal = "*"
          Action    = local.secret_lifecycle_actions
          Resource  = "*"
          Condition = { ArnNotEquals = { "aws:PrincipalArn" = var.break_glass_role_arn } }
        },
      ],
      [for s in local.break_glass_time_limits : {
        Sid       = s.Sid
        Effect    = "Deny"
        Principal = "*"
        Action    = concat(local.secret_write_actions, local.secret_lifecycle_actions)
        Resource  = "*"
        Condition = s.Condition
      }],
    )
  })
}

# --- the activation table --------------------------------------------------------------------

resource "aws_kms_key" "activation_table" {
  count                   = var.create_activation_table_key ? 1 : 0
  description             = "panasa-${var.environment} activation table (dedicated; DynamoDB only)"
  enable_key_rotation     = true
  deletion_window_in_days = 30
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = concat(
      [{
        Sid       = "KeyAdministrationOnly"
        Effect    = "Allow"
        Principal = { AWS = concat(var.key_admin_role_arns, [var.break_glass_role_arn]) }
        Action = [
          "kms:Describe*", "kms:Get*", "kms:List*", "kms:EnableKeyRotation", "kms:TagResource",
          "kms:UntagResource", "kms:PutKeyPolicy", "kms:DisableKey", "kms:EnableKey",
          "kms:ScheduleKeyDeletion", "kms:CancelKeyDeletion",
        ]
        Resource = "*"
      }],
      [{
        # Use ONLY through DynamoDB, ONLY for this table: the writer and the tenant runtimes.
        Sid       = "UseThroughDynamoDbForTheActivationTableOnly"
        Effect    = "Allow"
        Principal = { AWS = "arn:aws:iam::${data.aws_caller_identity.current.account_id}:root" }
        Action    = ["kms:Decrypt", "kms:Encrypt", "kms:GenerateDataKey*", "kms:ReEncrypt*", "kms:DescribeKey", "kms:CreateGrant"]
        Resource  = "*"
        Condition = merge(
          {
            StringEquals = {
              "kms:ViaService"                               = "dynamodb.${data.aws_region.current.region}.amazonaws.com"
              "kms:EncryptionContext:aws:dynamodb:tableName" = local.table_name
            }
          },
          {
            ArnLike = {
              "aws:PrincipalArn" = compact([
                var.activation_writer_role_arn, var.break_glass_role_arn, var.tenant_runtime_role_arn_pattern,
              ])
            }
          },
        )
      }],
    )
  })
  tags = { "panasa:purpose" = "activation-records" }
}

resource "aws_dynamodb_table" "activations" {
  name                        = local.table_name
  billing_mode                = "PAY_PER_REQUEST"
  hash_key                    = "PK"
  range_key                   = "SK"
  deletion_protection_enabled = true

  attribute {
    name = "PK"
    type = "S"
  }
  attribute {
    name = "SK"
    type = "S"
  }
  point_in_time_recovery {
    enabled = true
  }
  # F7-D1: explicit. kms_key_arn null => the AWS-managed key (aws/dynamodb), never AWS-owned.
  server_side_encryption {
    enabled     = true
    kms_key_arn = local.table_key_arn
  }
  tags = { "panasa:purpose" = "activation-records" }

  lifecycle {
    prevent_destroy = true
    precondition {
      condition     = !var.require_customer_managed_keys || local.table_key_arn != null
      error_message = "require_customer_managed_keys: the activation table needs a customer-managed key (activation_table_kms_key_arn or create_activation_table_key)."
    }
    precondition {
      condition     = !(var.activation_table_kms_key_arn != null && var.create_activation_table_key)
      error_message = "Supply a key ARN OR create a key, not both."
    }
  }
}

resource "aws_dynamodb_resource_policy" "activations" {
  # F71-D7: applied here, or by the customer's security-bootstrap role from `table_policy_json`
  count        = local.manage_policies ? 1 : 0
  resource_arn = aws_dynamodb_table.activations.arn
  policy       = local.table_policy
}

moved {
  from = aws_dynamodb_resource_policy.activations
  to   = aws_dynamodb_resource_policy.activations[0]
}

locals {
  table_policy = jsonencode({
    Version = "2012-10-17"
    Statement = concat(
      [{
        Sid       = "OnlyTheCustomerApprovalSystemWrites"
        Effect    = "Deny"
        Principal = "*"
        Action    = local.table_write_actions
        Resource  = aws_dynamodb_table.activations.arn
        Condition = { ArnNotEquals = { "aws:PrincipalArn" = [var.activation_writer_role_arn, var.break_glass_role_arn] } }
      }],
      [for s in local.break_glass_time_limits : {
        Sid       = s.Sid
        Effect    = "Deny"
        Principal = "*"
        Action    = concat(local.table_write_actions, ["dynamodb:PutResourcePolicy", "dynamodb:DeleteResourcePolicy", "dynamodb:RestoreTableToPointInTime"])
        Resource  = aws_dynamodb_table.activations.arn
        Condition = s.Condition
      }],
    )
  })
}

# --- per-tenant trust documents ----------------------------------------------------------------

resource "aws_secretsmanager_secret" "tenant_activation_anchors" {
  for_each                = local.all_tenants
  name                    = "panasa/${var.environment}/tenants/${each.value}/activation-trust-anchors"
  description             = "Tenant ${each.value}'s activation trust anchors (PUBLIC keys; value written by the customer trust publisher)"
  kms_key_id              = var.secrets_kms_key_arn
  recovery_window_in_days = 30
  tags                    = { "panasa:tenant" = each.value, "panasa:purpose" = "activation-trust-anchors" }

  lifecycle {
    prevent_destroy = true
  }
}

resource "aws_secretsmanager_secret_policy" "tenant_activation_anchors" {
  for_each   = local.manage_policies ? aws_secretsmanager_secret.tenant_activation_anchors : {}
  secret_arn = each.value.arn
  policy     = local.secret_policy
}

resource "aws_secretsmanager_secret" "tenant_trust_revocations" {
  for_each                = local.all_tenants
  name                    = "panasa/${var.environment}/tenants/${each.value}/trust-revocations"
  description             = "Tenant ${each.value}'s customer-signed trust revocation document (polled by its runtime; can only remove trust)"
  kms_key_id              = var.secrets_kms_key_arn
  recovery_window_in_days = 30
  tags                    = { "panasa:tenant" = each.value, "panasa:purpose" = "trust-revocations" }

  lifecycle {
    prevent_destroy = true
  }
}

resource "aws_secretsmanager_secret_policy" "tenant_trust_revocations" {
  for_each   = local.manage_policies ? aws_secretsmanager_secret.tenant_trust_revocations : {}
  secret_arn = each.value.arn
  policy     = local.secret_policy
}

# --- break-glass is audited ---------------------------------------------------------------------

resource "aws_cloudwatch_event_rule" "break_glass_assumed" {
  name        = "panasa-${var.environment}-break-glass-assumed"
  description = "Every assumption of the break-glass role (activation trust boundary)"
  event_pattern = jsonencode({
    source        = ["aws.sts"]
    "detail-type" = ["AWS API Call via CloudTrail"]
    detail = {
      eventName         = ["AssumeRole", "AssumeRoleWithSAML", "AssumeRoleWithWebIdentity"]
      requestParameters = { roleArn = [var.break_glass_role_arn] }
    }
  })
}

resource "aws_cloudwatch_event_target" "break_glass_assumed" {
  rule      = aws_cloudwatch_event_rule.break_glass_assumed.name
  target_id = "alarm-topic"
  arn       = var.alarm_topic_arn
}

output "table_arn" {
  value = aws_dynamodb_table.activations.arn
}

output "table_name" {
  value = aws_dynamodb_table.activations.name
}

output "table_kms_key_arn" {
  description = "null: the AWS-managed DynamoDB key"
  value       = local.table_key_arn
}

output "anchors_secret_arns" {
  description = "Active tenants only (decommissioned tenants' secrets are retained but not published)"
  value       = { for t in var.tenants : t => aws_secretsmanager_secret.tenant_activation_anchors[t].arn }
}

output "revocations_secret_arns" {
  description = "RETIRED (F71-D1b): frozen secrets, read by nothing; the platform no longer publishes them. Active tenants only"
  value       = { for t in var.tenants : t => aws_secretsmanager_secret.tenant_trust_revocations[t].arn }
}

output "secret_policy_json" {
  value = local.secret_policy
}

output "table_policy_json" {
  description = "The activation table's resource policy (applied by the customer's security-bootstrap role when trust_resource_policies_managed_by = security_bootstrap)"
  value       = local.table_policy
}

output "trust_resource_policies_managed_by" {
  value = var.trust_resource_policies_managed_by
}
