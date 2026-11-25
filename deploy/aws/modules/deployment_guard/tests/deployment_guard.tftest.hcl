# D16F F7-D2 L3 (AR-1124-5), F7.1 (AR-1124-9, F71-D5): deployments only through the pipeline
# (terraform test, MOCKED provider; nothing applied, no real IAM or EventBridge evaluation).
# Event-pattern semantics are additionally checked by a pure-Python matcher against sample
# CloudTrail events (packages/providers-aws/tests/test_iac_nonprod.py), still not real AWS.

mock_provider "aws" {}

mock_provider "aws" {
  alias = "us_east_1"
}

variables {
  environment                 = "nonprod"
  pipeline_role_arns          = ["arn:aws:iam::111111111111:role/panasa-nonprod-cicd-apply"]
  break_glass_role_arn        = "arn:aws:iam::111111111111:role/break-glass"
  pipeline_managed_role_names = ["panasa-nonprod-control-plane-task", "panasa-nonprod-decision-authority-task"]
  protected_task_role_arn_patterns = [
    "arn:aws:iam::111111111111:role/panasa-nonprod-rt-tenant-*",
    "arn:aws:iam::111111111111:role/panasa-nonprod-control-plane-*",
  ]
  ecr_repository_arns        = ["arn:aws:ecr:eu-west-2:111111111111:repository/panasa/nonprod/agent-runtime"]
  alarm_topic_arn            = "arn:aws:sns:eu-west-2:111111111111:panasa-nonprod-alarms"
  us_east_1_alarm_target_arn = "arn:aws:sns:us-east-1:111111111111:panasa-nonprod-global-alarms"
}

run "every_deployment_path_is_denied_to_everyone_but_the_pipeline" {
  command = apply

  assert {
    condition = alltrue([
      for a in [
        "ecs:RegisterTaskDefinition", "ecs:UpdateService", "ecs:CreateService", "ecs:RunTask", "ecs:StartTask",
        "ecs:ExecuteCommand", "ecs:CreateTaskSet", "ecs:UpdateTaskSet",
      ] :
      contains(one([for s in jsondecode(output.policy_json).Statement : s.Action if s.Sid == "OnlyThePipelineChangesTaskDefinitionsAndServices"]), a)
    ])
    error_message = "Task definitions, services, task sets, RunTask/StartTask overrides and ECS Exec change only through the pipeline."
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
    condition = (
      jsonencode(one([for s in jsondecode(output.policy_json).Statement : s.Action if s.Sid == "OnlyThePipelineSchedulesTasks"])) == jsonencode(["scheduler:CreateSchedule", "scheduler:UpdateSchedule"]) &&
      one([for s in jsondecode(output.policy_json).Statement : s.Condition.ArnLike["events:TargetArn"] if s.Sid == "OnlyThePipelineTargetsClustersFromRules"]) == ["arn:aws:ecs:*:*:cluster/*"]
    )
    error_message = "Schedules and rule targets that run tasks are reserved to the pipeline."
  }
  assert {
    condition = alltrue([
      for s in jsondecode(output.policy_json).Statement :
      s.Condition.ArnNotLike["aws:PrincipalArn"] == ["arn:aws:iam::111111111111:role/panasa-nonprod-cicd-apply", "arn:aws:iam::111111111111:role/break-glass"]
    ])
    error_message = "The only exceptions are the pipeline and break-glass."
  }
}

run "the_inline_copy_is_on_every_pipeline_managed_role_and_no_managed_policy_exists" {
  command = apply

  assert {
    condition     = jsonencode(output.inline_guarded_role_names) == jsonencode(["panasa-nonprod-control-plane-task", "panasa-nonprod-decision-authority-task"])
    error_message = "Every listed pipeline-managed role carries the inline denial."
  }
  assert {
    condition     = alltrue([for r in aws_iam_role_policy.guard : r.policy == output.policy_json])
    error_message = "The inline copy is exactly the denial."
  }
}

run "an_scp_and_an_operator_snippet_with_the_same_denial_are_provided" {
  command = apply

  assert {
    condition     = output.scp_json == output.policy_json && output.operator_permission_set_policy_json == output.policy_json
    error_message = "The organisation-level SCP and the operator snippet deny exactly the same."
  }
  assert {
    condition     = length(output.scp_json) <= 5120
    error_message = "The SCP fits the 5120-character SCP limit."
  }
}

run "changes_outside_the_pipeline_raise_an_alarm" {
  command = apply

  assert {
    condition = alltrue([
      for e in ["RegisterTaskDefinition", "UpdateService", "PutImage", "ExecuteCommand", "CreateTaskSet", "CreateSchedule", "PutTargets"] :
      contains(jsondecode(aws_cloudwatch_event_rule.deployment_outside_pipeline.event_pattern).detail.eventName, e)
    ])
    error_message = "The detective rule watches every guarded call."
  }
  assert {
    condition     = !contains(jsondecode(aws_cloudwatch_event_rule.deployment_outside_pipeline.event_pattern).detail.eventName, "PassRole")
    error_message = "PassRole is not a CloudTrail event; role passing is detected through the request parameters."
  }
  assert {
    condition     = aws_cloudwatch_event_target.deployment_outside_pipeline.arn == var.alarm_topic_arn && aws_cloudwatch_event_target.role_passing_outside_pipeline.arn == var.alarm_topic_arn
    error_message = "Alarms go to the alarm topic."
  }
}

run "the_detective_rules_match_on_the_caller_arn_and_exclude_only_pipeline_and_break_glass_sessions" {
  command = apply

  assert {
    condition = alltrue([
      for p in values(output.event_patterns) :
      jsondecode(p).detail.userIdentity.arn == [{ "anything-but" = { wildcard = [
        "arn:aws:sts::111111111111:assumed-role/panasa-nonprod-cicd-apply/*",
        "arn:aws:sts::111111111111:assumed-role/break-glass/*",
      ] } }]
    ])
    error_message = "userIdentity.arn (IAM users and root included), excluding only the pipeline and break-glass sessions."
  }
  assert {
    condition     = !strcontains(output.event_patterns.deployment_outside_pipeline, "sessionIssuer")
    error_message = "No sessionIssuer match (it misses IAM users and root)."
  }
}

run "role_passing_and_overrides_are_detected_from_request_parameters" {
  command = apply

  assert {
    condition = alltrue([
      for k in ["taskRoleArn", "executionRoleArn", "volumes"] :
      length([for o in jsondecode(output.event_patterns.role_passing_outside_pipeline).detail["$or"] : o if o.eventName == ["RegisterTaskDefinition"] && contains(keys(o.requestParameters), k)]) == 1
    ])
    error_message = "Task/execution roles and volumes in RegisterTaskDefinition are detected."
  }
  assert {
    condition = alltrue([
      for k in ["taskRoleArn", "executionRoleArn", "containerOverrides"] :
      length([for o in jsondecode(output.event_patterns.role_passing_outside_pipeline).detail["$or"] : o if o.eventName == ["RunTask", "StartTask"] && contains(keys(try(o.requestParameters.overrides, {})), k)]) == 1
    ])
    error_message = "RunTask/StartTask role and container overrides are detected."
  }
}

run "iam_and_organisation_events_are_watched_in_us_east_1" {
  command = apply

  assert {
    condition     = jsondecode(output.event_patterns.iam_outside_pipeline).source == ["aws.iam", "aws.organizations"]
    error_message = "IAM and Organizations events (delivered in us-east-1 only)."
  }
  assert {
    condition     = one([for o in jsondecode(output.event_patterns.iam_outside_pipeline).detail["$or"] : o.requestParameters.roleName if can(o.requestParameters.roleName)]) == [{ prefix = "panasa-nonprod-" }]
    error_message = "Changes to every panasa-<env>-* role, the pipeline roles included."
  }
  assert {
    condition     = aws_cloudwatch_event_target.iam_outside_pipeline.arn == var.us_east_1_alarm_target_arn
    error_message = "The us-east-1 rule forwards to the configured alarm target."
  }
}

run "forwarding_to_an_event_bus_needs_a_role" {
  command = plan
  variables {
    us_east_1_alarm_target_arn = "arn:aws:events:eu-west-2:111111111111:event-bus/default"
  }
  expect_failures = [aws_cloudwatch_event_target.iam_outside_pipeline]
}

run "inline_copies_never_target_the_pipeline_identities_or_foreign_roles" {
  command = plan
  variables {
    pipeline_managed_role_names = ["panasa-nonprod-cicd-plan"]
  }
  expect_failures = [aws_iam_role_policy.guard]
}

run "inline_copies_never_target_customer_operator_roles" {
  command = plan
  variables {
    pipeline_managed_role_names = ["operator"]
  }
  expect_failures = [aws_iam_role_policy.guard]
}

run "the_guard_is_mandatory_without_a_pipeline_role" {
  command = plan
  variables {
    pipeline_role_arns = []
  }
  expect_failures = [var.pipeline_role_arns]
}

run "the_guard_is_mandatory_without_pipeline_managed_roles" {
  command = plan
  variables {
    pipeline_managed_role_names = []
  }
  expect_failures = [var.pipeline_managed_role_names]
}
