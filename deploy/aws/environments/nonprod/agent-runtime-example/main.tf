# SUPERSEDED for Panasa non-production (D16F F2, D16F-C1, AR-1118-16): use ../tenant-runtime
# (one shared runtime per tenant). Kept, unchanged, as the documented per-agent topology.
#
# Example per-agent stack (D16E G5): what the Factory's deployment step would generate for ONE
# agent version. It creates only that agent's runtime service and roles, and reuses the shared
# network, cluster, database, keys and repository published by the network and platform
# stacks. Ten agents means ten of these small stacks and still one VPC, one endpoint set and
# one database.

module "agent" {
  source               = "../../../modules/agent_runtime"
  environment          = var.environment
  agent_id             = var.agent_id
  agent_version        = var.agent_version
  tenant_id            = var.tenant_id
  runtime_image_digest = var.runtime_image_digest
  health_check_command = var.health_check_command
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

variable "agent_id" {
  type = string
}

variable "agent_version" {
  type = number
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

variable "model_arns" {
  description = "Catalog model ARNs this agent may invoke (iam.bedrock_local_invoke_policy semantics)"
  type        = list(string)
  validation {
    condition     = length(var.model_arns) > 0 && alltrue([for a in var.model_arns : !strcontains(a, "*")])
    error_message = "List explicit catalog model ARNs; wildcards are refused."
  }
}

output "service_name" {
  value = module.agent.service_name
}
