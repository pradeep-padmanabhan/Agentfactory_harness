# Immutable audit storage in the separate logging account (logging-account apply role only).
module "audit" {
  source                   = "../../../modules/audit_bucket"
  environment              = var.environment
  bucket_name              = "panasa-${var.environment}-trust-audit-${var.logging_account_id}"
  workload_account_id      = var.workload_account_id
  exporter_role_arn        = var.exporter_role_arn
  migration_role_arn       = var.migration_role_arn
  retention_admin_role_arn = var.retention_admin_role_arn
  key_admin_role_arns      = var.key_admin_role_arns
  retention_days           = var.retention_days
}

# D16F F7.1 (AR-1124-9, F71-D1/D1a): the customer's revocation ledger (COMPLIANCE Object Lock,
# write-once, tenant-scoped read). PREPARED, NOT APPLIED: no bucket has been created. Its
# resources are owned by the customer's SECURITY-BOOTSTRAP role (modules/cicd_roles
# policies/apply_security_bootstrap.json.tpl); the logging-account pipeline role is DENIED every
# ledger change (apply_logging.json.tpl). Open item (reported): this stack must therefore be
# applied with the security-bootstrap role, or the ledger moved to its own customer-owned stack.
# COMPLIANCE retention is irreversible per object: see modules/revocation_ledger for cost,
# recovery and operational implications before choosing `revocation_ledger_retention_days`.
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

variable "trust_publisher_role_arn" {
  description = "The customer's trust-publisher role (workload account): the ledger's only writer"
  type        = string
}

variable "synthetic_tenants" {
  description = "Tenants whose runtimes read their own ledger prefix (synthetic only in Panasa non-production)"
  type        = list(string)
  default     = ["synthetic-a", "synthetic-b"]
}

variable "revocation_ledger_retention_days" {
  description = "COMPLIANCE retention of each ledger entry (irreversible per object; rehearsal default 1 day)"
  type        = number
  default     = 1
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

variable "workload_account_id" {
  type = string
}

variable "exporter_role_arn" {
  type = string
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
