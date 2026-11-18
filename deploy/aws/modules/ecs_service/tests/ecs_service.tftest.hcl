# Refusals built into every service (terraform test, MOCKED provider).

mock_provider "aws" {
  mock_data "aws_region" {
    defaults = {
      region = "eu-west-2"
    }
  }
  # valid ARN shapes for the mocked apply run (D16F-C2 assertions on computed policies)
  mock_resource "aws_iam_role" {
    defaults = {
      arn = "arn:aws:iam::111111111111:role/panasa-nonprod-mock"
    }
  }
  mock_resource "aws_cloudwatch_log_group" {
    defaults = {
      arn = "arn:aws:logs:eu-west-2:111111111111:log-group:/panasa/nonprod/mock"
    }
  }
  mock_resource "aws_ecs_task_definition" {
    defaults = {
      arn = "arn:aws:ecs:eu-west-2:111111111111:task-definition/panasa-nonprod-mock:1"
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
  secret_files = {
    db_password = { arn = "arn:aws:secretsmanager:eu-west-2:111111111111:secret:panasa/nonprod/database/factory-AbCdEf" }
  }
}

run "secrets_reach_the_task_as_tmpfs_files_never_as_environment" {
  command = apply # mocked provider: computed policy values are known after apply

  assert {
    condition     = !contains(keys(jsondecode(aws_ecs_task_definition.this.container_definitions)[0]), "secrets")
    error_message = "D16F-C2: no ECS secret injection into the environment."
  }
  assert {
    condition = jsondecode([for e in jsondecode(aws_ecs_task_definition.this.container_definitions)[0].environment : e.value if e.name == "PANASA_SECRET_MANIFEST"][0]) == {
      root  = "/dev/shm/panasa-secrets"
      files = [{ name = "db_password", arn = "arn:aws:secretsmanager:eu-west-2:111111111111:secret:panasa/nonprod/database/factory-AbCdEf" }]
    }
    error_message = "The manifest names the listed ARNs and file names only."
  }
  assert {
    condition     = jsondecode(aws_iam_role_policy.secret_files[0].policy).Statement[0].Resource == ["arn:aws:secretsmanager:eu-west-2:111111111111:secret:panasa/nonprod/database/factory-AbCdEf"]
    error_message = "The task role reads exactly the listed secret ARNs."
  }
  assert {
    condition     = !strcontains(aws_iam_role_policy.execution.policy, "secretsmanager")
    error_message = "The execution role cannot read any secret value."
  }
}

run "environment_secret_injection_is_refused" {
  command = plan
  variables {
    secrets = { PANASA_DB_PASSWORD = "arn:aws:secretsmanager:eu-west-2:111111111111:secret:x-AbCdEf" }
  }
  expect_failures = [var.secrets]
}

run "wildcard_secret_arns_are_refused" {
  command = plan
  variables {
    secret_files = { db = { arn = "arn:aws:secretsmanager:eu-west-2:111111111111:secret:*" } }
  }
  expect_failures = [var.secret_files]
}

run "the_secret_root_must_be_memory_backed" {
  command = plan
  variables {
    secret_root = "/run/secrets"
  }
  expect_failures = [var.secret_root]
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
