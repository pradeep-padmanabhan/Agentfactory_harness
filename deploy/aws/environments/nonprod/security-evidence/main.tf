# D16F F7.2 (P1-7, F72-D1): the SECURITY-EVIDENCE stack, the 11th non-production stack. PREPARED,
# NOT APPLIED (validated and tested with mocked providers only).
#
# Applied ONLY by the customer's SECURITY-BOOTSTRAP role in the LOGGING account
# (modules/cicd_roles policies/apply_security_bootstrap.json.tpl). The logging-account pipeline
# role is DENIED the revocation ledger and the evidence alarms (apply_logging.json.tpl); the
# workload pipeline cannot reach the logging account at all (its apply role cannot assume roles).
# Neither pipeline can therefore modify or remove the security-evidence boundary.
#
# This resolves the F7.1 open item: the revocation ledger moved here from the logging stack,
# whose pipeline role was already denied every ledger change.
#
# Contents:
# - the customer's revocation ledger (modules/revocation_ledger: COMPLIANCE Object Lock,
#   write-once, tenant-scoped read, customer KMS key);
# - evidence monitoring (modules/evidence_monitoring): export lag (missing data breaches),
#   export failures and reconciliation findings, per tenant, to the evidence alert topic;
# - the TENANT-SCOPED exporter identity policies (outputs only): the security-bootstrap role
#   holds no IAM permission (NoEscalation), so the customer's IAM administrator attaches each
#   to that tenant's exporter task role. Each allows write-once export and read-back
#   (duplicate-export verification) under that tenant's prefix only, with the customer key,
#   and denies every deletion or retention/lock/encryption/policy change.
#
# The audit evidence bucket itself stays in the logging stack (modules/audit_bucket): its bucket
# policy already denies every principal except the named retention admin any deletion or any
# change of lock, versioning, encryption, lifecycle or the policy, so the logging pipeline that
# creates it can never weaken it afterwards (D16E G6). Recorded as an implementation choice in
# the F7.2 report.

module "revocation_ledger" {
  source                   = "../../../modules/revocation_ledger"
  environment              = var.environment
  workload_account_id      = var.workload_account_id
  trust_publisher_role_arn = var.trust_publisher_role_arn
  break_glass_role_arn     = var.retention_admin_role_arn
  key_admin_role_arns      = var.key_admin_role_arns
  retention_days           = var.revocation_ledger_retention_days
  tenant_runtime_role_arns = {
    for t in var.synthetic_tenants : t => "arn:aws:iam::${var.workload_account_id}:role/panasa-${var.environment}-rt-tenant-${t}-task"
  }
}

module "evidence_monitoring" {
  source                 = "../../../modules/evidence_monitoring"
  environment            = var.environment
  tenants                = var.synthetic_tenants
  alert_topic_arn        = var.evidence_alert_topic_arn
  max_export_lag_seconds = var.max_export_lag_seconds
}

locals {
  evidence_prefix = "panasa-trust-audit/" # panasa_providers_aws.trust_audit_s3.KEY_PREFIX
  evidence_bucket = "arn:aws:s3:::${var.audit_bucket_name}"
  tenant_exporter_policies = {
    for t in var.synthetic_tenants : t => jsonencode({
      Version = "2012-10-17"
      Statement = [
        {
          # D16F F7 closure (AR-1124-14): the tenant's RUN-AUDIT stream only, never the tenant's
          # trust-audit (reset) stream; identical to trust_audit_s3.tenant_exporter_policy()
          Sid      = "WriteOnceAndReadBackOwnTenantOnly"
          Effect   = "Allow"
          Action   = ["s3:PutObject", "s3:PutObjectRetention", "s3:GetObject"]
          Resource = ["${local.evidence_bucket}/${local.evidence_prefix}${t}/run-audit.*"]
        },
        {
          Sid      = "CheckDestination"
          Effect   = "Allow"
          Action   = ["s3:GetBucketObjectLockConfiguration", "s3:GetBucketVersioning", "s3:GetEncryptionConfiguration"]
          Resource = [local.evidence_bucket]
        },
        {
          # The bucket uses S3 Bucket Keys, so the encryption context is the BUCKET ARN (an
          # object-ARN condition would never match); prefix confinement is the S3 policies'.
          Sid      = "CustomerKeyThroughS3ForThisBucketOnly"
          Effect   = "Allow"
          Action   = ["kms:GenerateDataKey", "kms:Decrypt"]
          Resource = [var.audit_kms_key_arn]
          Condition = {
            StringEquals = {
              "kms:ViaService"                   = "s3.${var.region}.amazonaws.com"
              "kms:EncryptionContext:aws:s3:arn" = local.evidence_bucket
            }
          }
        },
        {
          Sid         = "NeverAnotherTenant"
          Effect      = "Deny"
          Action      = ["s3:PutObject", "s3:PutObjectRetention", "s3:GetObject"]
          NotResource = ["${local.evidence_bucket}/${local.evidence_prefix}${t}/run-audit.*"]
        },
        {
          Sid    = "NeverAlterEvidence"
          Effect = "Deny"
          Action = [
            "s3:DeleteObject", "s3:DeleteObjectVersion", "s3:BypassGovernanceRetention",
            "s3:PutObjectLegalHold", "s3:PutBucketObjectLockConfiguration", "s3:PutBucketVersioning",
            "s3:PutEncryptionConfiguration", "s3:PutBucketPolicy", "s3:DeleteBucketPolicy",
            "s3:PutLifecycleConfiguration",
          ]
          Resource = "*"
        },
      ]
    })
  }
}

variable "workload_account_id" {
  type = string
}

variable "trust_publisher_role_arn" {
  description = "The customer's trust-publisher role (workload account): the ledger's only writer"
  type        = string
}

variable "retention_admin_role_arn" {
  description = "The customer's break-glass retention administrator (logging account)"
  type        = string
}

variable "key_admin_role_arns" {
  type = list(string)
}

variable "synthetic_tenants" {
  description = "Tenants (synthetic only in Panasa non-production)"
  type        = list(string)
  default     = ["synthetic-a", "synthetic-b"]
}

variable "revocation_ledger_retention_days" {
  description = "COMPLIANCE retention of each ledger entry (irreversible per object; rehearsal default 1 day)"
  type        = number
  default     = 1
}

variable "audit_bucket_name" {
  description = "The audit evidence bucket (logging stack output audit_bucket_name)"
  type        = string
  validation {
    condition     = can(regex("^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$", var.audit_bucket_name))
    error_message = "audit_bucket_name must be an S3 bucket name."
  }
}

variable "audit_kms_key_arn" {
  description = "The audit evidence key (logging stack output audit_kms_key_arn)"
  type        = string
  validation {
    condition     = can(regex("^arn:aws:kms:[a-z0-9-]+:[0-9]{12}:key/[A-Za-z0-9-]+$", var.audit_kms_key_arn))
    error_message = "audit_kms_key_arn must be a KMS key ARN."
  }
}

variable "evidence_alert_topic_arn" {
  description = "The evidence alert topic (logging stack output alert_topic_arn)"
  type        = string
}

variable "max_export_lag_seconds" {
  type    = number
  default = 900
}

output "trust_ledger_bucket" {
  value = module.revocation_ledger.bucket_name
}

output "trust_ledger_bucket_owner" {
  value = module.revocation_ledger.bucket_owner
}

output "trust_ledger_kms_key_arn" {
  value = module.revocation_ledger.kms_key_arn
}

output "evidence_alarm_names" {
  value = module.evidence_monitoring.alarm_names
}

output "tenant_exporter_policy_json" {
  description = "Per-tenant exporter identity policies: attached by the customer's IAM administrator to each tenant's exporter task role (the security-bootstrap role holds no IAM permission)"
  value       = local.tenant_exporter_policies
}
