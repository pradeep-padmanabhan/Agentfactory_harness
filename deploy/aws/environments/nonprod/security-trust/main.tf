# K-2 trust distribution (security-owned stack, D16E W5). Applied by the security owner after
# the platform stack has created the workload roles it attaches the read policy to. Kept as
# its own root because deploy/aws/k2_trust pins the AWS provider ~> 5.0 while the other stacks
# use ~> 6.0; separate state also keeps the publisher role out of the pipeline's reach.

module "k2" {
  source                   = "../../../k2_trust"
  deployment               = var.environment
  publisher_principal_arns = var.publisher_principal_arns
  signing_key_arns         = var.trust_signing_key_arns
  workload_role_names = [
    "panasa-${var.environment}-decision-authority-task",
    "panasa-${var.environment}-control-plane-task",
  ]
}

variable "publisher_principal_arns" {
  type = list(string)
}

variable "trust_signing_key_arns" {
  type = list(string)
}

output "parameter_name" {
  value = module.k2.parameter_name
}

output "publisher_role_arn" {
  value = module.k2.publisher_role_arn
}
