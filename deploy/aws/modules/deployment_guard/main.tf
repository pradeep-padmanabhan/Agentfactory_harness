# D16F F7-D2 L3 (AR-1124-5), reworked in F7.1 (AR-1124-9, F71-D5): task-definition, service,
# task-set, ECS Exec, image, schedule and role-passing changes ONLY through the deployment
# pipeline. MANDATORY for real AWS deployments (the platform stack always instantiates it; there
# is no switch). The full per-path map is docs/security/DEPLOYMENT_ENFORCEMENT_MAP.md.
#
# What this module does and does NOT enforce (no enforcement claim is made from mocked tests):
#
# * SCP OUTPUT (`scp_json`): the deny document for the customer's organisation. It is the only
#   control that would bind EVERY role in the account, including roles created later and
#   operator roles. It is output text only: the pipeline is denied `organizations:*` and never
#   attaches it. It is preventive ONLY once the CUSTOMER attaches it (customer evidence required;
#   impossible in a standalone account, which has no SCPs).
# * INLINE COPIES (`aws_iam_role_policy.guard`): the same denial as an inline policy on the
#   pipeline-managed `panasa-<env>-*` roles passed by name (never `panasa-<env>-cicd-*`, which
#   the apply role may not touch). F7 attached a MANAGED policy to arbitrary roles; the pipeline
#   is denied `iam:CreatePolicy`/`iam:AttachRolePolicy` and may only manage `panasa-<env>-*`
#   roles, so that was not deployable and has been removed (finding C2).
# * OPERATOR SNIPPET (`operator_permission_set_policy_json`): the same denial for the customer's
#   own operator (IAM Identity Center permission set / customer role) policies; the customer
#   applies it.
# * RESOURCE POLICIES: the image repositories' push policy (modules/ecr `push_principal_arns`).
# * DETECTIVE: CloudTrail-driven EventBridge rules (home region: ECS/ECR/Scheduler/EventBridge;
#   `us-east-1` through the `aws.us_east_1` provider alias: IAM and Organizations, which are
#   delivered there only). They match on `userIdentity.arn` (IAM users and root included), with
#   the pipeline and break-glass sessions excluded by assumed-role wildcard. `iam:PassRole` is a
#   permission check, not a CloudTrail event: role passing is detected through the role ARNs in
#   `RegisterTaskDefinition` and the overrides of `RunTask`/`StartTask` (finding C4).
#
# Residual risk (documented): root and break-glass are never constrained by an identity policy;
# a principal holding the pipeline role's rights bypasses every preventive layer until the
# detective rule fires; events from AWS services (no `userIdentity.arn`) are not matched.
# Mocked tests only; nothing applied; EventBridge pattern semantics (anything-but wildcard, $or)
# are AWS behaviour, to verify live.

terraform {
  required_version = ">= 1.6"
  required_providers {
    aws = {
      source                = "hashicorp/aws"
      version               = "~> 6.0"
      configuration_aliases = [aws.us_east_1]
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

variable "pipeline_managed_role_names" {
  description = "Pipeline-managed panasa-<env>-* roles (never panasa-<env>-cicd-*) that receive the inline copy of the denial. Other roles are covered only by the customer-attached SCP or the operator snippet."
  type        = list(string)
  validation {
    condition     = length(var.pipeline_managed_role_names) >= 1
    error_message = "List the pipeline-managed roles: the guard is mandatory, an empty list would leave no inline copy."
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

variable "us_east_1_alarm_target_arn" {
  description = "Target of the us-east-1 IAM/Organizations rule: an SNS topic in us-east-1, or the home-region event bus (then us_east_1_alarm_target_role_arn is required), which forwards to the alarm topic"
  type        = string
  validation {
    condition     = can(regex("^arn:aws:(sns:us-east-1:[0-9]{12}:[A-Za-z0-9_-]+|events:[a-z0-9-]+:[0-9]{12}:event-bus/[A-Za-z0-9._-]+)$", var.us_east_1_alarm_target_arn))
    error_message = "us_east_1_alarm_target_arn must be a us-east-1 SNS topic or an event bus ARN."
  }
}

variable "us_east_1_alarm_target_role_arn" {
  description = "Role EventBridge uses to forward to an event bus in another region (pipeline-managed panasa-<env>-* role)"
  type        = string
  default     = null
}

locals {
  allowed = concat(var.pipeline_role_arns, [var.break_glass_role_arn])
  # CloudTrail records assumed-role sessions as arn:aws:sts::<acct>:assumed-role/<name>/<session>
  # (the role path is dropped), so the exclusion is a wildcard per allowed role.
  allowed_identities = [
    for a in local.allowed :
    "arn:aws:sts::${element(split(":", a), 4)}:assumed-role/${element(split("/", a), length(split("/", a)) - 1)}/*"
  ]
  ecs_actions = [
    "ecs:RegisterTaskDefinition", "ecs:DeregisterTaskDefinition", "ecs:DeleteTaskDefinitions",
    "ecs:CreateService", "ecs:UpdateService", "ecs:DeleteService", "ecs:RunTask", "ecs:StartTask",
    "ecs:ExecuteCommand", "ecs:CreateTaskSet", "ecs:UpdateTaskSet", "ecs:DeleteTaskSet",
    "ecs:UpdateServicePrimaryTaskSet",
  ]
  ecr_actions = [
    "ecr:PutImage", "ecr:InitiateLayerUpload", "ecr:UploadLayerPart", "ecr:CompleteLayerUpload",
    "ecr:BatchDeleteImage", "ecr:SetRepositoryPolicy", "ecr:DeleteRepositoryPolicy",
    "ecr:PutImageTagMutability", "ecr:PutLifecyclePolicy", "ecr:DeleteRepository",
  ]
  statements = [
    {
      # Includes ExecuteCommand and enabling ECS Exec (Create/UpdateService, RunTask/StartTask
      # with enableExecuteCommand), and RunTask/StartTask command/entrypoint/environment/role
      # overrides: none of them is possible for a non-pipeline principal.
      Sid       = "OnlyThePipelineChangesTaskDefinitionsAndServices"
      Effect    = "Deny"
      Action    = local.ecs_actions
      Resource  = "*"
      Condition = { ArnNotLike = { "aws:PrincipalArn" = local.allowed } }
    },
    {
      # iam:PassRole is evaluated on RegisterTaskDefinition, RunTask/StartTask (overrides),
      # Create/UpdateService, CreateTaskSet and on schedules/rule targets that run tasks.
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
    {
      # EventBridge Scheduler has no target condition key: every schedule change is reserved
      # (an account dedicated to the Panasa workload is assumed; documented trade-off).
      Sid       = "OnlyThePipelineSchedulesTasks"
      Effect    = "Deny"
      Action    = ["scheduler:CreateSchedule", "scheduler:UpdateSchedule"]
      Resource  = "*"
      Condition = { ArnNotLike = { "aws:PrincipalArn" = local.allowed } }
    },
    {
      Sid      = "OnlyThePipelineTargetsClustersFromRules"
      Effect   = "Deny"
      Action   = ["events:PutTargets"]
      Resource = "*"
      Condition = {
        ArnNotLike = { "aws:PrincipalArn" = local.allowed }
        ArnLike    = { "events:TargetArn" = ["arn:aws:ecs:*:*:cluster/*"] }
      }
    },
  ]
  policy_json             = jsonencode({ Version = "2012-10-17", Statement = local.statements })
  forbidden_inline_prefix = "panasa-${var.environment}-cicd-"
}

# --- inline copies on the pipeline-managed roles ------------------------------------------------

resource "aws_iam_role_policy" "guard" {
  for_each = toset(var.pipeline_managed_role_names)
  name     = "panasa-${var.environment}-deployment-guard"
  role     = each.value
  policy   = local.policy_json

  lifecycle {
    precondition {
      condition     = startswith(each.value, "panasa-${var.environment}-") && !startswith(each.value, local.forbidden_inline_prefix)
      error_message = "Inline copies only on pipeline-managed panasa-<env>-* roles (never panasa-<env>-cicd-*, which the apply role may not touch). Other roles: SCP or operator snippet."
    }
  }
}

# --- detective rules (home region) --------------------------------------------------------------

resource "aws_cloudwatch_event_rule" "deployment_outside_pipeline" {
  name        = "panasa-${var.environment}-deployment-outside-pipeline"
  description = "Task definition, service, task set, ECS Exec, image, schedule or rule-target change by anyone but the pipeline"
  event_pattern = templatefile("${path.module}/event_patterns/deployment_outside_pipeline.json.tftpl", {
    allowed_identities = jsonencode(local.allowed_identities)
  })
}

resource "aws_cloudwatch_event_target" "deployment_outside_pipeline" {
  rule      = aws_cloudwatch_event_rule.deployment_outside_pipeline.name
  target_id = "alarm-topic"
  arn       = var.alarm_topic_arn
}

resource "aws_cloudwatch_event_rule" "role_passing_outside_pipeline" {
  name        = "panasa-${var.environment}-role-passing-outside-pipeline"
  description = "Task/execution role, volume, override or ECS Exec use outside the pipeline (PassRole is not a CloudTrail event)"
  event_pattern = templatefile("${path.module}/event_patterns/role_passing_outside_pipeline.json.tftpl", {
    allowed_identities = jsonencode(local.allowed_identities)
  })
}

resource "aws_cloudwatch_event_target" "role_passing_outside_pipeline" {
  rule      = aws_cloudwatch_event_rule.role_passing_outside_pipeline.name
  target_id = "alarm-topic"
  arn       = var.alarm_topic_arn
}

# --- detective rule (us-east-1: IAM and Organizations events are delivered there only) ------------

resource "aws_cloudwatch_event_rule" "iam_outside_pipeline" {
  provider    = aws.us_east_1
  name        = "panasa-${var.environment}-iam-outside-pipeline"
  description = "Changes to panasa-<env>-* roles or to organisation policies (SCP) by anyone but the pipeline"
  event_pattern = templatefile("${path.module}/event_patterns/iam_outside_pipeline.json.tftpl", {
    allowed_identities         = jsonencode(local.allowed_identities)
    protected_role_name_prefix = "panasa-${var.environment}-"
  })
}

resource "aws_cloudwatch_event_target" "iam_outside_pipeline" {
  provider  = aws.us_east_1
  rule      = aws_cloudwatch_event_rule.iam_outside_pipeline.name
  target_id = "alarm-forward"
  arn       = var.us_east_1_alarm_target_arn
  role_arn  = var.us_east_1_alarm_target_role_arn

  lifecycle {
    precondition {
      condition     = !strcontains(var.us_east_1_alarm_target_arn, ":event-bus/") || var.us_east_1_alarm_target_role_arn != null
      error_message = "Forwarding to an event bus needs us_east_1_alarm_target_role_arn."
    }
  }
}

output "policy_json" {
  description = "The denial (inline on the pipeline-managed roles)"
  value       = local.policy_json
}

output "scp_json" {
  description = "The same denial for the customer's organisation. OUTPUT ONLY: preventive for every role (including future ones) only once the CUSTOMER attaches it as an SCP; not possible in a standalone account. No enforcement is claimed."
  value       = local.policy_json
}

output "operator_permission_set_policy_json" {
  description = "The same denial for the customer's operator roles / IAM Identity Center permission sets (applied by the customer)"
  value       = local.policy_json
}

output "inline_guarded_role_names" {
  value = sort(keys(aws_iam_role_policy.guard))
}

output "allowed_identities" {
  description = "CloudTrail userIdentity.arn wildcards excluded from the detective rules"
  value       = local.allowed_identities
}

output "event_patterns" {
  value = {
    deployment_outside_pipeline   = aws_cloudwatch_event_rule.deployment_outside_pipeline.event_pattern
    role_passing_outside_pipeline = aws_cloudwatch_event_rule.role_passing_outside_pipeline.event_pattern
    iam_outside_pipeline          = aws_cloudwatch_event_rule.iam_outside_pipeline.event_pattern
  }
}
