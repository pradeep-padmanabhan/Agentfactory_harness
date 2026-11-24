# One tenant's shared Harness runtime (D16F F2, AR-1118-16): applied ONCE per tenant at
# onboarding, never per agent. Agent versions are then published into this runtime by the
# Factory's deployment step; no agent ever gets its own service, task definition, role or
# container in Panasa non-production. Ten agents of one tenant are one service; two tenants
# are two services with separate roles and credentials.
#
# Replaces ../agent-runtime-example for Panasa non-production only (that stack is kept as the
# documented alternative topology). The tenant's database login and control credential must
# exist first (platform stack: /panasa/<environment>/tenants/<tenant>/*).

module "tenant" {
  source               = "../../../modules/tenant_runtime"
  environment          = var.environment
  tenant_id            = var.tenant_id
  runtime_image_digest = var.runtime_image_digest
  health_check_command = var.health_check_command
  limits               = var.limits
  artifact_delivery    = var.artifact_delivery # D16F-R3: "control" until real-AWS validation
  # D16F F6: signed activation is always on; the deployer pins the approved anchor document
  activation_anchor_sha256 = var.activation_anchor_sha256
  task_policy_json = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid      = "InvokeApprovedModelsOnly"
      Effect   = "Allow"
      Action   = ["bedrock:InvokeModel", "bedrock:InvokeModelWithResponseStream", "bedrock:CountTokens"]
      Resource = var.model_arns
    }]
  })
}

variable "tenant_id" {
  type = string
}

variable "runtime_image_digest" {
  type = string
}

variable "health_check_command" {
  type = list(string)
}

variable "limits" {
  description = "Per-tenant limits, including the PostgreSQL connection budget (see modules/tenant_runtime)"
  type = object({
    max_agents                 = optional(number, 32)
    max_inflight               = optional(number, 64)
    max_agent_inflight         = optional(number, 16)
    db_max_connections         = optional(number, 10)
    db_acquire_timeout_seconds = optional(number, 5)
  })
  default = {}
}

variable "model_arns" {
  description = "Catalog model ARNs this tenant's agents may invoke (iam.bedrock_local_invoke_policy semantics)"
  type        = list(string)
  validation {
    condition     = length(var.model_arns) > 0 && alltrue([for a in var.model_arns : !strcontains(a, "*")])
    error_message = "List explicit catalog model ARNs; wildcards are refused."
  }
}

output "service_name" {
  value = module.tenant.service_name
}

variable "artifact_delivery" {
  description = "control (default) or reconcile (pull from the artifact bucket; needs F5 runtime S3 wiring)"
  type        = string
  default     = "control"
}

variable "activation_anchor_sha256" {
  description = "SHA-256 of the approved activation trust-anchor document of this tenant (D16F F6)"
  type        = string
}
