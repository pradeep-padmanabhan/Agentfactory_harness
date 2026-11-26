# D16F F6/F7 (AR-1124-1, AR-1124-5): customer-signed activation for the tenant runtimes, which
# in AWS non-production run ONLY in signed mode (the AWS release image and the runtime's start-up
# invariant refuse pin-only; modules/tenant_runtime always sets signed) and poll a
# customer-signed revocation document. The resources live in modules/activation_trust (F7); the
# moved blocks below keep the F6 addresses (nothing has been applied anywhere).
#
# F7-D2 L3: deployments only through the pipeline are MANDATORY here (modules/deployment_guard
# and the image repositories' push policy in main.tf).
#
# Prepared and tested with mocked providers only; nothing applied. Real IAM/KMS evaluation is
# part of the separately gated real-AWS validation.

variable "activation_writer_role_arn" {
  description = "The customer approval system's role (writes signed activation records)"
  type        = string
}

variable "trust_publisher_role_arn" {
  description = "The customer's trust-publisher role (writes the anchor and revocation documents)"
  type        = string
}

variable "decommissioned_tenants" {
  description = "Tenants being decommissioned (documents retained until break-glass removal; see docs/operations/TRUST_ROTATION_AND_REVOCATION.md)"
  type        = list(string)
  default     = []
}

variable "activation_table_encryption" {
  description = <<-EOT
    F7-D1 (AR-1124-5). Default: the AWS-managed DynamoDB key (approved for Panasa
    non-production). Enterprise: supply kms_key_arn or create_key = true, and set
    require_customer_managed_keys = true to refuse any plan without a customer-managed key.
  EOT
  type = object({
    kms_key_arn                   = optional(string)
    create_key                    = optional(bool, false)
    require_customer_managed_keys = optional(bool, false)
  })
  default = {}
}

variable "break_glass_max_session_seconds" {
  type    = number
  default = 3600
}

variable "deployment_pipeline_role_arns" {
  description = "F7-D2 L3: the ONLY principals that change task definitions/services, push images or pass runtime roles (mandatory)"
  type        = list(string)
}

variable "deployment_guarded_role_names" {
  description = "F7.1 (F71-D5): pipeline-managed panasa-<env>-* roles (never panasa-<env>-cicd-*) that receive the inline copy of the guard; the platform task roles are always added. Other roles: the customer-attached SCP (output deployment_guard_scp_json) or the operator snippet (mandatory)"
  type        = list(string)
}

variable "deployment_us_east_1_alarm_target_arn" {
  description = "F7.1 (F71-D5): target of the us-east-1 IAM/Organizations detective rule (a us-east-1 SNS topic, or the home event bus with deployment_us_east_1_alarm_target_role_arn)"
  type        = string
}

variable "deployment_us_east_1_alarm_target_role_arn" {
  type    = string
  default = null
}

variable "break_glass_mechanism" {
  description = "F7.1 (F71-D6): iam_user_mfa or identity_center (customer decision; no default)"
  type        = string
}

variable "break_glass_identity_tag_key" {
  description = "identity_center: the principal tag that identifies the break-glass operator"
  type        = string
  default     = "PanasaBreakGlassOperator"
}

# F7.1 (F71-D1): the customer's revocation ledger in the LOGGING account (modules/revocation_ledger
# in ../security-evidence since F7.2 (F72-D1), applied by the customer's security-bootstrap role). Published to the tenant
# runtimes as platform parameters; the platform never reads or writes the ledger itself.
variable "trust_ledger_bucket" {
  type = string
  validation {
    condition     = can(regex("^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$", var.trust_ledger_bucket))
    error_message = "trust_ledger_bucket must be an S3 bucket name."
  }
}

variable "trust_ledger_bucket_owner" {
  description = "The logging account that owns the ledger (sent as ExpectedBucketOwner)"
  type        = string
  validation {
    condition     = can(regex("^[0-9]{12}$", var.trust_ledger_bucket_owner)) && var.trust_ledger_bucket_owner != var.account_id
    error_message = "trust_ledger_bucket_owner must be the 12-digit LOGGING account (not this workload account)."
  }
}

variable "trust_ledger_kms_key_arn" {
  type = string
  validation {
    condition     = can(regex("^arn:aws:kms:[a-z0-9-]+:[0-9]{12}:key/[A-Za-z0-9-]+$", var.trust_ledger_kms_key_arn))
    error_message = "trust_ledger_kms_key_arn must be a KMS key ARN."
  }
}

module "activation_trust" {
  source                          = "../../../modules/activation_trust"
  environment                     = var.environment
  tenants                         = var.synthetic_tenants
  decommissioned_tenants          = var.decommissioned_tenants
  secrets_kms_key_arn             = module.keys.key_arns["secrets"]
  activation_writer_role_arn      = var.activation_writer_role_arn
  trust_publisher_role_arn        = var.trust_publisher_role_arn
  break_glass_role_arn            = var.break_glass_role_arn
  break_glass_max_session_seconds = var.break_glass_max_session_seconds
  break_glass_mechanism           = var.break_glass_mechanism
  break_glass_identity_tag_key    = var.break_glass_identity_tag_key
  # F7.1 (F71-D7): the workload pipeline is denied trust resource policies; the customer's
  # security-bootstrap role applies the documents output below.
  trust_resource_policies_managed_by = "security_bootstrap"
  alarm_topic_arn                    = module.observability.alarm_topic_arn
  activation_table_kms_key_arn       = var.activation_table_encryption.kms_key_arn
  create_activation_table_key        = var.activation_table_encryption.create_key
  require_customer_managed_keys      = var.activation_table_encryption.require_customer_managed_keys
  key_admin_role_arns                = var.key_admin_role_arns
  tenant_runtime_role_arn_pattern    = "arn:aws:iam::${var.account_id}:role/panasa-${var.environment}-rt-tenant-*"
}

module "deployment_guard" {
  source = "../../../modules/deployment_guard"
  providers = {
    aws           = aws
    aws.us_east_1 = aws.us_east_1
  }
  environment          = var.environment
  pipeline_role_arns   = var.deployment_pipeline_role_arns
  break_glass_role_arn = var.break_glass_role_arn
  pipeline_managed_role_names = distinct(concat(var.deployment_guarded_role_names, [
    element(split("/", module.control_plane.task_role_arn), 1),
    element(split("/", module.decision_authority.task_role_arn), 1),
  ]))
  us_east_1_alarm_target_arn      = var.deployment_us_east_1_alarm_target_arn
  us_east_1_alarm_target_role_arn = var.deployment_us_east_1_alarm_target_role_arn
  protected_task_role_arn_patterns = [
    "arn:aws:iam::${var.account_id}:role/panasa-${var.environment}-*",
  ]
  ecr_repository_arns = values(module.ecr.repository_arns)
  alarm_topic_arn     = module.observability.alarm_topic_arn
}

# F7.1 outputs for the customer (nothing here is applied by the workload pipeline):
output "trust_table_policy_json" {
  description = "Activation-table resource policy: applied by the customer's security-bootstrap role (F71-D7)"
  value       = module.activation_trust.table_policy_json
}

output "trust_secret_policy_json" {
  description = "Tenant trust-secret resource policy: applied by the customer's security-bootstrap role (F71-D7)"
  value       = module.activation_trust.secret_policy_json
}

output "deployment_guard_scp_json" {
  description = "SCP for the customer's organisation administrator to attach (not attached by Terraform; no enforcement claimed until customer evidence)"
  value       = module.deployment_guard.scp_json
}

output "deployment_guard_operator_policy_json" {
  description = "The same denial for the customer's operator roles / Identity Center permission sets"
  value       = module.deployment_guard.operator_permission_set_policy_json
}

moved {
  from = aws_dynamodb_table.activations
  to   = module.activation_trust.aws_dynamodb_table.activations
}

moved {
  from = aws_dynamodb_resource_policy.activations
  to   = module.activation_trust.aws_dynamodb_resource_policy.activations
}

moved {
  from = aws_secretsmanager_secret.tenant_activation_anchors
  to   = module.activation_trust.aws_secretsmanager_secret.tenant_activation_anchors
}

moved {
  from = aws_secretsmanager_secret_policy.tenant_activation_anchors
  to   = module.activation_trust.aws_secretsmanager_secret_policy.tenant_activation_anchors
}
