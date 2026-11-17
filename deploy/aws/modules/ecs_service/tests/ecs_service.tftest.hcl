# Refusals built into every service (terraform test, MOCKED provider).

mock_provider "aws" {
  mock_data "aws_region" {
    defaults = {
      region = "eu-west-2"
    }
  }
}

variables {
  environment              = "nonprod"
  name                     = "control-plane"
  image                    = "111111111111.dkr.ecr.eu-west-2.amazonaws.com/panasa/nonprod/factory-control-plane@sha256:2222222222222222222222222222222222222222222222222222222222222222"
  ecr_repository_arn       = "arn:aws:ecr:eu-west-2:111111111111:repository/panasa/nonprod/factory-control-plane"
  cluster_arn              = "arn:aws:ecs:eu-west-2:111111111111:cluster/panasa-nonprod"
  permissions_boundary_arn = "arn:aws:iam::111111111111:policy/panasa-nonprod-workload-boundary"
  subnet_ids               = ["subnet-0a1b2c3d4e5f60718"]
  security_group_ids       = ["sg-0a1b2c3d4e5f60718"]
  health_check_command     = ["CMD", "python", "/opt/panasa/healthcheck.py"]
  secrets = {
    PANASA_DB_PASSWORD = "arn:aws:secretsmanager:eu-west-2:111111111111:secret:panasa/nonprod/database/factory-AbCdEf"
  }
}

run "hardened_task_definition" {
  command = plan

  assert {
    condition     = jsondecode(aws_ecs_task_definition.this.container_definitions)[0].readonlyRootFilesystem == true
    error_message = "Read-only root filesystem."
  }
  assert {
    condition     = jsondecode(aws_ecs_task_definition.this.container_definitions)[0].user == "10001:10001"
    error_message = "Non-root user."
  }
  assert {
    condition     = contains(jsondecode(aws_ecs_task_definition.this.container_definitions)[0].linuxParameters.capabilities.drop, "ALL")
    error_message = "All Linux capabilities dropped."
  }
  assert {
    condition     = aws_ecs_service.this.enable_execute_command == false && aws_ecs_service.this.network_configuration[0].assign_public_ip == false
    error_message = "No ECS Exec, no public IP."
  }
  assert {
    condition     = aws_iam_role.task.permissions_boundary == var.permissions_boundary_arn && aws_iam_role.execution.permissions_boundary == var.permissions_boundary_arn
    error_message = "Both roles carry the permissions boundary."
  }
  assert {
    condition     = aws_ecs_service.this.deployment_minimum_healthy_percent == 100
    error_message = "The previous version keeps serving until the new one is healthy (R22)."
  }
}

run "a_tag_is_refused" {
  command = plan
  variables {
    image = "111111111111.dkr.ecr.eu-west-2.amazonaws.com/panasa/nonprod/factory-control-plane:latest"
  }
  expect_failures = [var.image]
}

run "local_mock_auth_is_refused" {
  command = plan
  variables {
    environment_variables = { PANASA_DEPLOYMENT_TARGET = "local" }
  }
  expect_failures = [var.environment_variables]
}

run "secrets_are_never_plain_environment_variables" {
  command = plan
  variables {
    environment_variables = { PANASA_DB_PASSWORD = "do-not-do-this" }
  }
  expect_failures = [var.environment_variables]
}

run "the_orchestrator_switch_cannot_be_set_directly" {
  command = plan
  variables {
    environment_variables = { PANASA_ORCHESTRATOR_TEST_ACTIVATION = "enabled-incomplete" }
  }
  expect_failures = [var.environment_variables]
}

run "the_test_window_is_refused_in_production" {
  command = plan
  variables {
    environment              = "production"
    orchestrator_test_window = { approval_ref = "H6NP-0001" }
  }
  expect_failures = [var.orchestrator_test_window]
}

run "the_test_window_needs_an_approval_reference" {
  command = plan
  variables {
    orchestrator_test_window = { approval_ref = "" }
  }
  expect_failures = [var.orchestrator_test_window]
}

run "root_is_refused" {
  command = plan
  variables {
    container_user = "0:0"
  }
  expect_failures = [var.container_user]
}
