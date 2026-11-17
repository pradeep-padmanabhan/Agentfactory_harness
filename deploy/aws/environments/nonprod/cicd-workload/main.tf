# Pipeline identities for the WORKLOAD account (applied once by a named human administrator).
module "cicd" {
  source            = "../../../modules/cicd_roles"
  environment       = var.environment
  kind              = "workload"
  github_repository = var.github_repository
  state_bucket_arn  = var.state_bucket_arn
  state_key_prefix  = "${var.environment}/"
  state_kms_key_arn = var.state_kms_key_arn
}

variable "github_repository" {
  type = string
}

variable "state_bucket_arn" {
  type = string
}

variable "state_kms_key_arn" {
  type = string
}

output "plan_role_arn" {
  value = module.cicd.plan_role_arn
}

output "apply_role_arn" {
  value = module.cicd.apply_role_arn
}

output "permissions_boundary_arn" {
  value = module.cicd.permissions_boundary_arn
}
