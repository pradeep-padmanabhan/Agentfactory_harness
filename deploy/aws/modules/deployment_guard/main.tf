# D16F F7-D2 L3 (AR-1124-5): task-definition, service, image and role-passing changes ONLY
# through the deployment pipeline. MANDATORY for real AWS deployments (the platform stack always
# instantiates it; there is no switch).
#
# Why: signed activation is enforced by the runtime (image profile + start-up invariant), but
# whoever can register a task definition, update a service, push an image or pass the task role
# could try to run a development image or strip the configuration. This module closes those
# paths for every principal except the pipeline role(s) and break-glass:
#
# * PREVENTIVE (account): a managed deny policy attached to every guarded role (humans' and
#   automation roles in the account). Output `scp_json` is the same denial for the customer's
#   organisation (SCP), which also binds roles created later.
# * PREVENTIVE (resource): the image repositories' policies (modules/ecr `push_principal_arns`)
#   deny image writes to everyone but the pipeline and break-glass; tags are immutable and
#   services deploy by digest only (modules/ecs_service, modules/tenant_runtime).
# * DETECTIVE: a CloudTrail-driven rule alarms on any such call by any other principal.
#
# Residual risk (documented): the account root and break-glass are not constrained by an
# identity policy; a principal holding the pipeline role's rights can bypass the preventive
# layers until the detective rule fires. Mocked tests only; nothing applied.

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

variable "pipeline_role_arns" {
  description = "The deployment pipeline role(s): the ONLY principals that register task definitions, change services, push images or pass task roles"
  type        = list(string)
  validation {
    condition = length(var.pipeline_role_arns) >= 1 && alltrue([
      for a in var.pipeline_role_arns : can(regex("^arn:aws:iam::[0-9]{12}:role/[A-Za-z0-9+=,.@_/-]+$", a))
    ])
    error_message = "At least one pipeline role ARN is required (the guard is mandatory)."
  }
}

variable "break_glass_role_arn" {
  type = string
  validation {
    condition     = can(regex("^arn:aws:iam::[0-9]{12}:role/[A-Za-z0-9+=,.@_/-]+$", var.break_glass_role_arn))
    error_message = "break_glass_role_arn must be an IAM role ARN."
  }
}

variable "guarded_role_names" {
  description = "Every other role in the account that could otherwise deploy (operators, developers, other automation). The deny policy is attached to each."
  type        = list(string)
  validation {
    condition     = length(var.guarded_role_names) >= 1
    error_message = "List the account's other roles: the guard is mandatory, an empty list would leave it unattached."
  }
}

variable "protected_task_role_arn_patterns" {
  description = "Task and execution roles of the platform and tenant runtimes (only the pipeline may pass them)"
  type        = list(string)
  validation {
    condition     = length(var.protected_task_role_arn_patterns) >= 1
    error_message = "At least one protected role pattern is required."
  }
}

variable "ecr_repository_arns" {
  type = list(string)
}

variable "alarm_topic_arn" {
  type = string
}

locals {
  allowed = concat(var.pipeline_role_arns, [var.break_glass_role_arn])
  ecs_actions = [
    "ecs:RegisterTaskDefinition", "ecs:DeregisterTaskDefinition", "ecs:DeleteTaskDefinitions",
    "ecs:CreateService", "ecs:UpdateService", "ecs:DeleteService", "ecs:RunTask", "ecs:StartTask",
  ]
  ecr_actions = [
    "ecr:PutImage", "ecr:InitiateLayerUpload", "ecr:UploadLayerPart", "ecr:CompleteLayerUpload",
    "ecr:BatchDeleteImage", "ecr:SetRepositoryPolicy", "ecr:DeleteRepositoryPolicy",
    "ecr:PutImageTagMutability", "ecr:PutLifecyclePolicy", "ecr:DeleteRepository",
  ]
  statements = [
    {
      Sid       = "OnlyThePipelineChangesTaskDefinitionsAndServices"
      Effect    = "Deny"
      Action    = local.ecs_actions
      Resource  = "*"
      Condition = { ArnNotLike = { "aws:PrincipalArn" = local.allowed } }
    },
    {
      Sid       = "OnlyThePipelinePassesRuntimeRoles"
      Effect    = "Deny"
      Action    = ["iam:PassRole"]
      Resource  = var.protected_task_role_arn_patterns
      Condition = { ArnNotLike = { "aws:PrincipalArn" = local.allowed } }
    },
    {
      Sid       = "OnlyThePipelineReplacesImages"
      Effect    = "Deny"
      Action    = local.ecr_actions
      Resource  = var.ecr_repository_arns
      Condition = { ArnNotLike = { "aws:PrincipalArn" = local.allowed } }
    },
  ]
}

resource "aws_iam_policy" "guard" {
  name        = "panasa-${var.environment}-deployment-guard"
  description = "F7-D2 L3: deployments only through the pipeline (attached to every guarded role)"
  policy      = jsonencode({ Version = "2012-10-17", Statement = local.statements })
}

resource "aws_iam_role_policy_attachment" "guard" {
  for_each   = toset(var.guarded_role_names)
  role       = each.value
  policy_arn = aws_iam_policy.guard.arn
}

resource "aws_cloudwatch_event_rule" "deployment_outside_pipeline" {
  name        = "panasa-${var.environment}-deployment-outside-pipeline"
  description = "Task definition, service, image or role-passing change by anyone but the pipeline"
  event_pattern = jsonencode({
    source        = ["aws.ecs", "aws.ecr", "aws.iam"]
    "detail-type" = ["AWS API Call via CloudTrail"]
    detail = {
      eventName = concat(
        [for a in local.ecs_actions : split(":", a)[1]],
        [for a in local.ecr_actions : split(":", a)[1]],
        ["PassRole"],
      )
      userIdentity = {
        sessionContext = {
          sessionIssuer = { arn = [{ "anything-but" = local.allowed }] }
        }
      }
    }
  })
}

resource "aws_cloudwatch_event_target" "deployment_outside_pipeline" {
  rule      = aws_cloudwatch_event_rule.deployment_outside_pipeline.name
  target_id = "alarm-topic"
  arn       = var.alarm_topic_arn
}

output "policy_json" {
  value = aws_iam_policy.guard.policy
}

output "scp_json" {
  description = "The same denial for the customer's organisation (attach as an SCP; binds roles created later)"
  value       = jsonencode({ Version = "2012-10-17", Statement = local.statements })
}

output "guarded_role_names" {
  value = sort(keys(aws_iam_role_policy_attachment.guard))
}
