# Immutable audit storage in the separate logging account (logging-account apply role only).
module "audit" {
  source              = "../../../modules/audit_bucket"
  environment         = var.environment
  bucket_name         = "panasa-${var.environment}-trust-audit-${var.logging_account_id}"
  workload_account_id = var.workload_account_id
  exporter_role_arn   = var.exporter_role_arn
  migration_role_arn  = var.migration_role_arn
  # D16F F7 closure (AR-1124-14, Option A): per-tenant evidence exporter roles, created by the
  # customer IAM administrator; adding one after creation is a retention-admin policy change
  tenant_exporter_role_arns = var.tenant_exporter_role_arns
  retention_admin_role_arn  = var.retention_admin_role_arn
  key_admin_role_arns       = var.key_admin_role_arns
  retention_days            = var.retention_days
}

# D16F F7.2 (F72-D1): the customer's revocation ledger moved to the SECURITY-EVIDENCE stack
# (environments/nonprod/security-evidence), applied only by the customer's security-bootstrap
# role. This stack's pipeline role remains DENIED every ledger change (apply_logging.json.tpl),
# so the F7.1 open item (this stack could not be applied by its own pipeline) is resolved.

variable "workload_account_id" {
  type = string
}

variable "exporter_role_arn" {
  type = string
}

variable "tenant_exporter_role_arns" {
  description = "Per-tenant audit evidence exporter roles in the workload account (tenant => role ARN; at most 25 per bucket)"
  type        = map(string)
  default     = {}
}

variable "migration_role_arn" {
  type = string
}

variable "retention_admin_role_arn" {
  type = string
}

variable "key_admin_role_arns" {
  type = list(string)
}

variable "retention_days" {
  type    = number
  default = 1
}

output "tenant_evidence_buckets" {
  description = "D16F F7 final acceptance: tenant => evidence bucket (each tenant in exactly one bucket; shards add their own module instance and merge into this map)"
  value       = { for tenant in sort(keys(var.tenant_exporter_role_arns)) : tenant => module.audit.bucket_name }
}

output "audit_bucket_name" {
  value = module.audit.bucket_name
}

output "audit_kms_key_arn" {
  value = module.audit.kms_key_arn
}

output "verifier_role_arn" {
  value = module.audit.verifier_role_arn
}

output "alert_topic_arn" {
  value = module.audit.alert_topic_arn
}
