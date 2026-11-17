# Pipeline identities for the separate LOGGING account (applied once by a named human
# administrator of that account). They manage only the audit bucket, its key, topic and
# verifier role, and can never delete evidence or weaken retention.
module "cicd" {
  source            = "../../../modules/cicd_roles"
  environment       = var.environment
  kind              = "logging"
  github_repository = var.github_repository
  state_bucket_arn  = var.state_bucket_arn
  state_key_prefix  = "${var.environment}/"
  state_kms_key_arn = var.state_kms_key_arn
  audit_bucket_name = var.audit_bucket_name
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

variable "audit_bucket_name" {
  type = string
}

output "plan_role_arn" {
  value = module.cicd.plan_role_arn
}

output "apply_role_arn" {
  value = module.cicd.apply_role_arn
}
