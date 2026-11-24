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
  description = "F7-D2 L3: every other role in the account that could otherwise deploy; the guard policy is attached to each (mandatory)"
  type        = list(string)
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
  alarm_topic_arn                 = module.observability.alarm_topic_arn
  activation_table_kms_key_arn    = var.activation_table_encryption.kms_key_arn
  create_activation_table_key     = var.activation_table_encryption.create_key
  require_customer_managed_keys   = var.activation_table_encryption.require_customer_managed_keys
  key_admin_role_arns             = var.key_admin_role_arns
  tenant_runtime_role_arn_pattern = "arn:aws:iam::${var.account_id}:role/panasa-${var.environment}-rt-tenant-*"
}

module "deployment_guard" {
  source               = "../../../modules/deployment_guard"
  environment          = var.environment
  pipeline_role_arns   = var.deployment_pipeline_role_arns
  break_glass_role_arn = var.break_glass_role_arn
  guarded_role_names   = var.deployment_guarded_role_names
  protected_task_role_arn_patterns = [
    "arn:aws:iam::${var.account_id}:role/panasa-${var.environment}-*",
  ]
  ecr_repository_arns = values(module.ecr.repository_arns)
  alarm_topic_arn     = module.observability.alarm_topic_arn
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
