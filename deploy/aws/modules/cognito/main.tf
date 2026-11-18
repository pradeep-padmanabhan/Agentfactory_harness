# Factory user sign-in for Panasa non-production (D16E G3, decision E-2: Cognito User Pools).
# PREPARED, NOT APPLIED.
#
# - MFA is REQUIRED for every user (TOTP; SMS disabled). Cognito access tokens carry no `amr`
#   claim, so MFA is a property of THIS pool's configuration, not of each token; the control
#   plane's OIDC adapter asserts it is configured to rely on a pool with MFA ON.
# - No self sign-up; administrators create users. Advanced security in enforced mode.
# - Short-lived tokens (access/id 15 minutes, refresh 12 hours), refresh-token revocation on,
#   no implicit flow, authorization-code + PKCE only, no client secret for the browser client.
# - Role and scope are Cognito GROUPS: panasa-<admin|developer|analyst|auditor> and
#   tenant:<tenant>:env:<environment> (the adapter's claim-mapping convention).
# - Another customer OIDC IdP can replace this pool later: only issuer, audience/client id and
#   the claim mapping change (federation-ready).

terraform {
  required_version = ">= 1.6"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 6.0"
    }
  }
}

variable "environment" {
  type = string
}

variable "callback_urls" {
  type = list(string)
  validation {
    condition     = alltrue([for u in var.callback_urls : startswith(u, "https://")])
    error_message = "Callback URLs must be HTTPS."
  }
}

variable "logout_urls" {
  type = list(string)
}

variable "domain_prefix" {
  description = "Hosted UI domain prefix"
  type        = string
}

variable "tenant_scopes" {
  description = "tenant ids for which a tenant:<id>:env:<environment> group is created"
  type        = list(string)
  default     = []
}

variable "tags" {
  type    = map(string)
  default = {}
}

resource "aws_cognito_user_pool" "this" {
  name                     = "panasa-${var.environment}-factory"
  mfa_configuration        = "ON"
  deletion_protection      = "ACTIVE"
  username_attributes      = ["email"]
  auto_verified_attributes = ["email"]

  software_token_mfa_configuration {
    enabled = true
  }

  admin_create_user_config {
    allow_admin_create_user_only = true
  }

  password_policy {
    minimum_length                   = 14
    require_lowercase                = true
    require_uppercase                = true
    require_numbers                  = true
    require_symbols                  = true
    temporary_password_validity_days = 1
  }

  account_recovery_setting {
    recovery_mechanism {
      name     = "verified_email"
      priority = 1
    }
  }

  user_pool_add_ons {
    advanced_security_mode = "ENFORCED"
  }
  tags = var.tags
}

resource "aws_cognito_user_pool_domain" "this" {
  domain       = var.domain_prefix
  user_pool_id = aws_cognito_user_pool.this.id
}

resource "aws_cognito_user_pool_client" "console" {
  name                                 = "factory-console"
  user_pool_id                         = aws_cognito_user_pool.this.id
  generate_secret                      = false
  allowed_oauth_flows_user_pool_client = true
  allowed_oauth_flows                  = ["code"]
  allowed_oauth_scopes                 = ["openid", "email"]
  supported_identity_providers         = ["COGNITO"]
  callback_urls                        = var.callback_urls
  logout_urls                          = var.logout_urls
  explicit_auth_flows                  = ["ALLOW_REFRESH_TOKEN_AUTH"]
  prevent_user_existence_errors        = "ENABLED"
  enable_token_revocation              = true
  access_token_validity                = 15
  id_token_validity                    = 15
  refresh_token_validity               = 12

  token_validity_units {
    access_token  = "minutes"
    id_token      = "minutes"
    refresh_token = "hours"
  }
}

resource "aws_cognito_user_group" "role" {
  for_each     = toset(["admin", "developer", "analyst", "auditor"])
  name         = "panasa-${each.value}" # matches the control plane's default PANASA_COGNITO_ROLE_GROUPS
  user_pool_id = aws_cognito_user_pool.this.id
  description  = "Factory role ${each.value}"
}

resource "aws_cognito_user_group" "scope" {
  for_each     = toset(var.tenant_scopes)
  name         = "tenant:${each.value}:env:${var.environment}"
  user_pool_id = aws_cognito_user_pool.this.id
  description  = "Tenant ${each.value} in ${var.environment}"
}

output "user_pool_id" {
  value = aws_cognito_user_pool.this.id
}

output "issuer" {
  value = "https://${aws_cognito_user_pool.this.endpoint}"
}

output "user_pool_arn" {
  value = aws_cognito_user_pool.this.arn
}

output "console_client_id" {
  value = aws_cognito_user_pool_client.console.id
}
