# Per-agent runtime consumes shared infrastructure (terraform test, MOCKED provider). Shows the
# dependency order network -> platform -> agent: the agent stack only READS the identifiers
# the other two publish, creates no shared resource, deploys by digest, and keeps H-6 (no
# orchestrator test switch) unless an approved non-production window is passed.

mock_provider "aws" {
  mock_data "aws_ssm_parameter" {
    defaults = {
      value = "subnet-0a1b2c3d4e5f60718"
    }
  }
  mock_data "aws_region" {
    defaults = {
      region = "eu-west-2"
    }
  }
}

override_data {
  target = data.aws_ssm_parameter.platform["runtime_repository_url"]
  values = { value = "111111111111.dkr.ecr.eu-west-2.amazonaws.com/panasa/nonprod/agent-runtime" }
}

override_data {
  target = data.aws_ssm_parameter.platform["runtime_db_secret_arn"]
  values = { value = "arn:aws:secretsmanager:eu-west-2:111111111111:secret:panasa/nonprod/database/runtime-AbCdEf" }
}

override_data {
  target = data.aws_ssm_parameter.platform["permissions_boundary_arn"]
  values = { value = "arn:aws:iam::111111111111:policy/panasa-nonprod-workload-boundary" }
}

override_data {
  target = data.aws_ssm_parameter.platform["cluster_arn"]
  values = { value = "arn:aws:ecs:eu-west-2:111111111111:cluster/panasa-nonprod" }
}

override_data {
  target = data.aws_ssm_parameter.platform["runtime_repository_arn"]
  values = { value = "arn:aws:ecr:eu-west-2:111111111111:repository/panasa/nonprod/agent-runtime" }
}

override_data {
  target = data.aws_ssm_parameter.platform["logs_kms_key_arn"]
  values = { value = "arn:aws:kms:eu-west-2:111111111111:key/logs" }
}

override_data {
  target = data.aws_ssm_parameter.platform["secrets_kms_key_arn"]
  values = { value = "arn:aws:kms:eu-west-2:111111111111:key/secrets" }
}

override_data {
  target = data.aws_ssm_parameter.platform["db_endpoint"]
  values = { value = "panasa-nonprod-postgres.example.eu-west-2.rds.amazonaws.com" }
}

variables {
  environment          = "nonprod"
  agent_id             = "synthetic-faq"
  agent_version        = 3
  tenant_id            = "synthetic-a"
  runtime_image_digest = "sha256:1111111111111111111111111111111111111111111111111111111111111111"
  health_check_command = ["CMD", "python", "/opt/panasa/healthcheck.py"]
}

run "an_agent_is_one_small_service_on_shared_infrastructure" {
  command = plan

  assert {
    condition     = module.service.service_name == "panasa-nonprod-rt-synthetic-faq-v3"
    error_message = "One service per agent version."
  }
  assert {
    condition     = !contains(output.environment_names, "PANASA_ORCHESTRATOR_TEST_ACTIVATION") && contains(output.environment_names, "PANASA_AGENT_ID")
    error_message = "H-6: no orchestrator test switch by default."
  }
}

run "an_approved_window_sets_the_switch_in_nonprod_only_with_its_reference" {
  command = plan
  variables {
    orchestrator_test_window = { approval_ref = "H6NP-0001" }
  }
  assert {
    condition     = contains(output.environment_names, "PANASA_ORCHESTRATOR_TEST_ACTIVATION") && contains(output.environment_names, "PANASA_H6NP_APPROVAL_REF")
    error_message = "The window sets the switch together with its approval reference."
  }
}

run "a_tag_is_never_deployed" {
  command = plan
  variables {
    runtime_image_digest = "latest"
  }
  expect_failures = [var.runtime_image_digest]
}
