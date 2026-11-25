# CI/CD deployment roles for ONE account (D16E G6). PREPARED, NOT APPLIED.
#
# Replaces the legacy AdministratorAccess bootstrap role (S-15). Created once per account by
# a human administrator (this stack is the only one not applied by the pipeline itself).
#
# - GitHub OIDC federation: no stored AWS access keys anywhere (R31, S-04).
# - PLAN role (both kinds): read-only refresh plus Terraform state read and its lock file; trusted only for
#   the repository's `<environment>-plan` GitHub environment.
# - APPLY role: only the approved Terraform resource types (policies/apply_<kind>.json.tpl),
#   trusted only for the `<environment>-apply` GitHub environment, whose required reviewers are
#   the approval gate. Every role it creates MUST carry the permissions boundary; it may pass
#   roles only to the listed AWS services; it can never touch the pipeline identities, the
#   boundary, users, access keys, the organization, CloudTrail/GuardDuty/Config, or audit
#   retention controls, and it cannot assume other roles (so it cannot reach the logging
#   account).
# - kind = "logging" builds the separate logging-account pair, which manages only the audit
#   bucket, its key, topic and verifier role, and can never delete evidence.
#
# - SECURITY-BOOTSTRAP role (F7.1, F71-D7, optional: `security_bootstrap_principal_arns`):
#   a separate CUSTOMER-OWNED role that alone applies the resource policies of the trust
#   resources (activation-table resource policy, tenant trust-secret policies, the activation-
#   table and revocation-ledger KMS key policies, the revocation-ledger bucket). The workload
#   apply role is explicitly DENIED those actions, so the deployment pipeline can never grant
#   itself access to, or weaken, a trust policy. The customer may instead provide its own role
#   with policies/apply_security_bootstrap.json.tpl (output `rendered_policies`). Its name sits
#   under the pipeline prefix, so the workload apply role can never modify it.
#
# Target model for customers (Phase 3): the customer owns Git, CI/CD and these roles; their
# pipeline PULLS the generated Terraform. Panasa holds no customer credentials (F0, R57/R58).

terraform {
  required_version = ">= 1.6"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 6.0"
    }
  }
}

data "aws_caller_identity" "current" {}
data "aws_region" "current" {}

variable "environment" {
  type = string
}

variable "kind" {
  description = "workload | logging"
  type        = string
  validation {
    condition     = contains(["workload", "logging"], var.kind)
    error_message = "kind must be workload or logging."
  }
}

variable "github_repository" {
  description = "owner/repo allowed to assume the roles"
  type        = string
  validation {
    condition     = can(regex("^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$", var.github_repository))
    error_message = "github_repository must be owner/repo."
  }
}

variable "create_oidc_provider" {
  description = "false when the account already has the GitHub OIDC provider"
  type        = bool
  default     = true
}

variable "state_bucket_arn" {
  type = string
}

variable "state_key_prefix" {
  type = string
}

variable "state_kms_key_arn" {
  type = string
}

variable "audit_bucket_name" {
  description = "kind = logging only"
  type        = string
  default     = ""
}

variable "max_session_seconds" {
  type    = number
  default = 3600
}

variable "security_bootstrap_principal_arns" {
  description = "F71-D7: customer principals allowed to assume the security-bootstrap role (empty: no role created; the customer supplies its own with the rendered policy)"
  type        = list(string)
  default     = []
  validation {
    condition     = alltrue([for a in var.security_bootstrap_principal_arns : can(regex("^arn:aws:iam::[0-9]{12}:(role|user)/[A-Za-z0-9+=,.@_/-]+$", a))])
    error_message = "security_bootstrap_principal_arns must be IAM role or user ARNs (never a wildcard or an account root)."
  }
}

variable "tags" {
  type    = map(string)
  default = {}
}

locals {
  account    = data.aws_caller_identity.current.account_id
  region     = data.aws_region.current.region
  prefix     = "panasa-${var.environment}-cicd"
  oidc_host  = "token.actions.githubusercontent.com"
  oidc_arn   = var.create_oidc_provider ? aws_iam_openid_connect_provider.github[0].arn : "arn:aws:iam::${local.account}:oidc-provider/${local.oidc_host}"
  boundary   = "arn:aws:iam::${local.account}:policy/panasa-${var.environment}-workload-boundary"
  plan_role  = "arn:aws:iam::${local.account}:role/${local.prefix}-plan"
  apply_role = "arn:aws:iam::${local.account}:role/${local.prefix}-apply"
  template_vars = {
    account_id        = local.account
    region            = local.region
    environment       = var.environment
    boundary_arn      = local.boundary
    plan_role_arn     = local.plan_role
    apply_role_arn    = local.apply_role
    state_bucket_arn  = var.state_bucket_arn
    state_key_prefix  = var.state_key_prefix
    state_kms_key_arn = var.state_kms_key_arn
    audit_bucket_name = var.audit_bucket_name
    mirror_bucket_arn = "arn:aws:s3:::panasa-${var.environment}-clamav-mirror-${local.account}"
  }
}

check "logging_needs_bucket" {
  assert {
    condition     = var.kind != "logging" || var.audit_bucket_name != ""
    error_message = "kind = logging needs audit_bucket_name."
  }
}

resource "aws_iam_openid_connect_provider" "github" {
  count          = var.create_oidc_provider ? 1 : 0
  url            = "https://${local.oidc_host}"
  client_id_list = ["sts.amazonaws.com"]
  tags           = var.tags
}

resource "aws_iam_policy" "boundary" {
  name        = "panasa-${var.environment}-workload-boundary"
  description = "Ceiling for every role the Panasa apply role creates"
  policy      = templatefile("${path.module}/policies/boundary_workload.json.tpl", local.template_vars)
  tags        = var.tags
}

data "aws_iam_policy_document" "trust" {
  for_each = toset(["plan", "apply"])
  statement {
    effect  = "Allow"
    actions = ["sts:AssumeRoleWithWebIdentity"]
    principals {
      type        = "Federated"
      identifiers = [local.oidc_arn]
    }
    condition {
      test     = "StringEquals"
      variable = "${local.oidc_host}:aud"
      values   = ["sts.amazonaws.com"]
    }
    # Only jobs bound to the named GitHub environment (apply: required reviewers = approval gate).
    condition {
      test     = "StringEquals"
      variable = "${local.oidc_host}:sub"
      values   = ["repo:${var.github_repository}:environment:${var.environment}-${var.kind}-${each.key}"]
    }
  }
}

resource "aws_iam_role" "plan" {
  name                 = "${local.prefix}-plan"
  assume_role_policy   = data.aws_iam_policy_document.trust["plan"].json
  max_session_duration = var.max_session_seconds
  tags                 = var.tags
}

resource "aws_iam_role_policy" "plan" {
  name   = "plan-read-only"
  role   = aws_iam_role.plan.id
  policy = templatefile("${path.module}/policies/plan_readonly.json.tpl", local.template_vars)
}

resource "aws_iam_role" "apply" {
  name                 = "${local.prefix}-apply"
  assume_role_policy   = data.aws_iam_policy_document.trust["apply"].json
  max_session_duration = var.max_session_seconds
  tags                 = var.tags
}

resource "aws_iam_role_policy" "apply" {
  name   = "apply-approved-resources"
  role   = aws_iam_role.apply.id
  policy = templatefile("${path.module}/policies/apply_${var.kind}.json.tpl", local.template_vars)
}

# --- F71-D7: customer security-bootstrap role (separate from workload deployment) ---------------

locals {
  rendered_policies = {
    plan               = templatefile("${path.module}/policies/plan_readonly.json.tpl", local.template_vars)
    apply              = templatefile("${path.module}/policies/apply_${var.kind}.json.tpl", local.template_vars)
    boundary           = templatefile("${path.module}/policies/boundary_workload.json.tpl", local.template_vars)
    security_bootstrap = templatefile("${path.module}/policies/apply_security_bootstrap.json.tpl", local.template_vars)
  }
}

resource "aws_iam_role" "security_bootstrap" {
  count = length(var.security_bootstrap_principal_arns) > 0 ? 1 : 0
  name  = "${local.prefix}-security-bootstrap"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { AWS = var.security_bootstrap_principal_arns }
      Action    = "sts:AssumeRole"
    }]
  })
  max_session_duration = var.max_session_seconds
  tags                 = var.tags
}

resource "aws_iam_role_policy" "security_bootstrap" {
  count  = length(aws_iam_role.security_bootstrap)
  name   = "security-bootstrap-trust-resources"
  role   = aws_iam_role.security_bootstrap[0].id
  policy = local.rendered_policies.security_bootstrap
}

output "rendered_policies" {
  description = "Rendered policy documents (plan, apply, boundary, security_bootstrap) for review and tests"
  value       = local.rendered_policies
}

output "security_bootstrap_role_arn" {
  description = "null when the customer supplies its own security-bootstrap role"
  value       = one(aws_iam_role.security_bootstrap[*].arn)
}

output "plan_role_arn" {
  value = aws_iam_role.plan.arn
}

output "apply_role_arn" {
  value = aws_iam_role.apply.arn
}

output "permissions_boundary_arn" {
  value = aws_iam_policy.boundary.arn
}
