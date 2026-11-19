# SUPERSEDED for Panasa non-production (D16F F2, D16F-C1, AR-1118-16): modules/tenant_runtime
# (one shared runtime per tenant) replaces it there. Kept, unchanged and documented, as the
# alternative per-agent topology; the customer-hosted topology is not changed by D16F-C1.
#
# One agent's runtime service (D16E G1/G5). This is the ONLY thing created per agent version:
# an ECS service from the shared runtime image, its two roles, its log group and its service
# discovery record. It reads the shared network (network_lookup) and the shared platform
# identifiers the platform stack publishes under /panasa/<environment>/platform/*. It never
# creates a VPC, subnet, endpoint, security group, database, cluster or repository.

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

variable "agent_id" {
  type = string
  validation {
    condition     = can(regex("^[a-z0-9][a-z0-9-]{1,28}$", var.agent_id))
    error_message = "agent_id must be 2-29 lowercase letters, digits or dashes."
  }
}

variable "agent_version" {
  type = number
}

variable "runtime_image_digest" {
  description = "sha256:<64 hex> of the approved runtime image (the repository comes from the platform)"
  type        = string
  validation {
    condition     = can(regex("^sha256:[0-9a-f]{64}$", var.runtime_image_digest))
    error_message = "runtime_image_digest must be sha256:<64 hex>."
  }
}

variable "tenant_id" {
  type = string
}

variable "environment_variables" {
  description = "Non-secret runtime configuration for this agent"
  type        = map(string)
  default     = {}
}

variable "task_policy_json" {
  description = "This agent's own permissions only (its signing key, its tool secrets, its model ARNs)"
  type        = string
  default     = null
}

variable "orchestrator_test_window" {
  description = "H6-NP only (see ecs_service); null by default"
  type        = object({ approval_ref = string })
  default     = null
}

variable "health_check_command" {
  description = "Container health check (exec form) matching the runtime image"
  type        = list(string)
}

variable "cpu" {
  type    = number
  default = 1024
}

variable "memory" {
  type    = number
  default = 2048
}

variable "tags" {
  type    = map(string)
  default = {}
}

module "network" {
  source      = "../network_lookup"
  environment = var.environment
}

locals {
  platform_root = "/panasa/${var.environment}/platform"
  platform_keys = toset([
    "cluster_arn", "runtime_repository_arn", "runtime_repository_url", "logs_kms_key_arn",
    "secrets_kms_key_arn", "permissions_boundary_arn", "runtime_db_secret_arn", "db_endpoint",
  ])
}

data "aws_ssm_parameter" "platform" {
  for_each = local.platform_keys
  name     = "${local.platform_root}/${each.value}"
}

locals {
  p = { for k, v in data.aws_ssm_parameter.platform : k => nonsensitive(v.value) }
}

module "service" {
  source                   = "../ecs_service"
  environment              = var.environment
  name                     = "rt-${var.agent_id}-v${var.agent_version}"
  image                    = "${local.p["runtime_repository_url"]}@${var.runtime_image_digest}"
  ecr_repository_arn       = local.p["runtime_repository_arn"]
  cluster_arn              = local.p["cluster_arn"]
  cpu                      = var.cpu
  memory                   = var.memory
  subnet_ids               = module.network.app_subnet_ids
  security_group_ids       = [module.network.workloads_security_group_id]
  service_namespace_id     = module.network.service_namespace_id
  permissions_boundary_arn = local.p["permissions_boundary_arn"]
  logs_kms_key_arn         = local.p["logs_kms_key_arn"]
  secrets_kms_key_arn      = local.p["secrets_kms_key_arn"]
  task_policy_json         = var.task_policy_json
  orchestrator_test_window = var.orchestrator_test_window
  health_check_command     = var.health_check_command
  environment_variables = merge(var.environment_variables, {
    RUNTIME_ENVIRONMENT     = "test"
    PANASA_DB_HOST          = local.p["db_endpoint"]
    PANASA_DB_SSLMODE       = "verify-full"
    PANASA_TENANT_ID        = var.tenant_id
    PANASA_AGENT_ID         = var.agent_id
    PANASA_AGENT_PIN        = tostring(var.agent_version)
    PANASA_DB_PASSWORD_FILE = "/dev/shm/panasa-secrets/db_password"
  })
  secret_files = { # D16F-C2
    db_password = { arn = local.p["runtime_db_secret_arn"] }
  }
  tags = merge(var.tags, { "panasa:agent" = var.agent_id, "panasa:tenant" = var.tenant_id })
}

output "service_name" {
  value = module.service.service_name
}

output "task_role_arn" {
  value = module.service.task_role_arn
}

output "environment_names" {
  value = module.service.environment_names
}
