# K-1 signing keys (security-owned stack, D16E W4). Applied by the KMS administrator's role,
# NOT by the pipeline apply role, which deliberately cannot create policies or unbounded
# roles (G6). PV-K1 (`providers-aws` pv_k1, `tests/test_pv_k1_live.py`) runs against these
# keys before anything signs with them.
#
# Signer bindings use the DETERMINISTIC role names the platform stack creates
# (panasa-<environment>-<service>-task), so this stack can be applied first. The key ARNs are
# published to SSM for the platform stack to read.

module "k1" {
  source                   = "../../../k1_signing"
  signing_keys             = var.signing_keys
  approval_signer_role_arn = var.approval_signer_role_arn
  factory_signer_role_arn  = "arn:aws:iam::${var.account_id}:role/panasa-${var.environment}-control-plane-task"
  trust_signer_role_arn    = var.trust_signer_role_arn
  ssm_writer_role_arns     = ["arn:aws:iam::${var.account_id}:role/panasa-${var.environment}-trust-publisher"]
  key_admin_role_arns      = var.key_admin_role_arns
  public_key_reader_arns = [
    "arn:aws:iam::${var.account_id}:role/panasa-${var.environment}-trust-publisher",
    "arn:aws:iam::${var.account_id}:role/panasa-${var.environment}-decision-authority-task",
  ]
}

variable "signing_keys" {
  type = map(object({
    purpose     = string
    tenant_id   = string
    environment = string
    algorithm   = string
  }))
}

variable "approval_signer_role_arn" {
  description = "The approval system's signer role (non-production: a Panasa test approver role)"
  type        = string
}

variable "trust_signer_role_arn" {
  type = string
}

variable "key_admin_role_arns" {
  type = list(string)
}

resource "aws_ssm_parameter" "key_arns" {
  name        = "/panasa/${var.environment}/security/signing-key-arns"
  description = "K-1 signing key ARNs (public identifiers only)"
  type        = "String"
  value       = jsonencode(module.k1.key_arns)
}

output "key_arns" {
  value = module.k1.key_arns
}
