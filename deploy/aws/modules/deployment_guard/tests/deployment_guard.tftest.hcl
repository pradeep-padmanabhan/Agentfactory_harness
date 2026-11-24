# D16F F7-D2 L3 (AR-1124-5): deployments only through the pipeline (terraform test, MOCKED
# provider; nothing applied, no real IAM evaluation).

mock_provider "aws" {
  mock_resource "aws_iam_policy" {
    defaults = {
      arn = "arn:aws:iam::111111111111:policy/panasa-nonprod-deployment-guard"
    }
  }
}

variables {
  environment          = "nonprod"
  pipeline_role_arns   = ["arn:aws:iam::111111111111:role/panasa-nonprod-cicd-apply"]
  break_glass_role_arn = "arn:aws:iam::111111111111:role/break-glass"
  guarded_role_names   = ["operator", "developer", "panasa-nonprod-cicd-plan"]
  protected_task_role_arn_patterns = [
    "arn:aws:iam::111111111111:role/panasa-nonprod-rt-tenant-*",
    "arn:aws:iam::111111111111:role/panasa-nonprod-control-plane-*",
  ]
  ecr_repository_arns = ["arn:aws:ecr:eu-west-2:111111111111:repository/panasa/nonprod/agent-runtime"]
  alarm_topic_arn     = "arn:aws:sns:eu-west-2:111111111111:panasa-nonprod-alarms"
}

run "every_deployment_path_is_denied_to_everyone_but_the_pipeline" {
  command = apply

  assert {
    condition = alltrue([
      for a in ["ecs:RegisterTaskDefinition", "ecs:UpdateService", "ecs:CreateService", "ecs:RunTask"] :
      contains(one([for s in jsondecode(output.policy_json).Statement : s.Action if s.Sid == "OnlyThePipelineChangesTaskDefinitionsAndServices"]), a)
    ])
    error_message = "Task definitions and services change only through the pipeline."
  }
  assert {
    condition     = jsonencode(one([for s in jsondecode(output.policy_json).Statement : s.Resource if s.Sid == "OnlyThePipelinePassesRuntimeRoles"])) == jsonencode(var.protected_task_role_arn_patterns)
    error_message = "Only the pipeline can pass the runtime roles."
  }
  assert {
    condition     = contains(one([for s in jsondecode(output.policy_json).Statement : s.Action if s.Sid == "OnlyThePipelineReplacesImages"]), "ecr:PutImage")
    error_message = "Only the pipeline pushes images (no development image can replace the release image)."
  }
  assert {
    condition = alltrue([
      for s in jsondecode(output.policy_json).Statement :
      s.Condition.ArnNotLike["aws:PrincipalArn"] == ["arn:aws:iam::111111111111:role/panasa-nonprod-cicd-apply", "arn:aws:iam::111111111111:role/break-glass"]
    ])
    error_message = "The only exceptions are the pipeline and break-glass."
  }
}

run "the_guard_is_attached_to_every_guarded_role" {
  command = apply

  assert {
    condition     = jsonencode(output.guarded_role_names) == jsonencode(["developer", "operator", "panasa-nonprod-cicd-plan"])
    error_message = "Every listed role carries the deny policy."
  }
}

run "an_scp_with_the_same_denial_is_provided" {
  command = apply

  assert {
    condition     = output.scp_json == output.policy_json
    error_message = "The organisation-level SCP denies exactly the same."
  }
}

run "changes_outside_the_pipeline_raise_an_alarm" {
  command = apply

  assert {
    condition = alltrue([
      for e in ["RegisterTaskDefinition", "UpdateService", "PutImage", "PassRole"] :
      contains(jsondecode(aws_cloudwatch_event_rule.deployment_outside_pipeline.event_pattern).detail.eventName, e)
    ])
    error_message = "The detective rule watches every guarded call."
  }
  assert {
    condition     = aws_cloudwatch_event_target.deployment_outside_pipeline.arn == var.alarm_topic_arn
    error_message = "Alarms go to the alarm topic."
  }
}

run "the_guard_is_mandatory_without_a_pipeline_role" {
  command = plan
  variables {
    pipeline_role_arns = []
  }
  expect_failures = [var.pipeline_role_arns]
}

run "the_guard_is_mandatory_without_guarded_roles" {
  command = plan
  variables {
    guarded_role_names = []
  }
  expect_failures = [var.guarded_role_names]
}
