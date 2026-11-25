# D16F F2 (AR-1118-16): ONE shared runtime service per tenant (terraform test, MOCKED
# provider). The tenant stack only READS the identifiers the network and platform stacks
# publish, takes ITS OWN tenant's database and control credentials, is never pinned to an
# agent, deploys by digest and keeps H-6 unless an approved non-production window is passed.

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
  target = data.aws_ssm_parameter.tenant["runtime_db_secret_arn"]
  values = { value = "arn:aws:secretsmanager:eu-west-2:111111111111:secret:panasa/nonprod/database/runtime-synthetic-a-AbCdEf" }
}

override_data {
  target = data.aws_ssm_parameter.tenant["runtime_control_secret_arn"]
  values = { value = "arn:aws:secretsmanager:eu-west-2:111111111111:secret:panasa/nonprod/tenants/synthetic-a/runtime-control-AbCdEf" }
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

override_data {
  target = data.aws_ssm_parameter.platform["activation_table_arn"]
  values = { value = "arn:aws:dynamodb:eu-west-2:111111111111:table/panasa-nonprod-activations" }
}

override_data {
  target = data.aws_ssm_parameter.tenant["activation_anchors_secret_arn"]
  values = { value = "arn:aws:secretsmanager:eu-west-2:111111111111:secret:panasa/nonprod/tenants/synthetic-a/activation-trust-anchors-AbCdEf" }
}

override_data {
  target = data.aws_ssm_parameter.platform["trust_ledger_bucket"]
  values = { value = "panasa-nonprod-revocation-ledger-222222222222" }
}

override_data {
  target = data.aws_ssm_parameter.platform["trust_ledger_bucket_owner"]
  values = { value = "222222222222" }
}

override_data {
  target = data.aws_ssm_parameter.platform["trust_ledger_kms_key_arn"]
  values = { value = "arn:aws:kms:eu-west-2:222222222222:key/ledger" }
}

override_data {
  target = data.aws_ssm_parameter.platform["activation_table_kms_key_arn"]
  values = { value = "none" }
}

override_data {
  target = data.aws_ssm_parameter.platform["alarm_topic_arn"]
  values = { value = "arn:aws:sns:eu-west-2:111111111111:panasa-nonprod-alarms" }
}

variables {
  activation_anchor_sha256 = "2222222222222222222222222222222222222222222222222222222222222222"
  environment              = "nonprod"
  tenant_id                = "synthetic-a"
  runtime_image_digest     = "sha256:1111111111111111111111111111111111111111111111111111111111111111"
  health_check_command     = ["CMD", "python", "/opt/panasa/healthcheck.py"]
}

run "a_tenant_is_one_shared_service_never_pinned_to_an_agent" {
  command = plan

  assert {
    condition     = module.service.service_name == "panasa-nonprod-rt-tenant-synthetic-a"
    error_message = "One service per tenant."
  }
  assert {
    condition = alltrue([
      for k in ["PANASA_RUNTIME_MODE", "TENANT_ID", "PANASA_TENANT_CONTROL_TOKEN_FILE", "PANASA_DB_PASSWORD_FILE", "PANASA_TENANT_MAX_AGENTS"] :
      contains(output.environment_names, k)
    ])
    error_message = "The tenant runtime mode, tenant, credential files and limits are set."
  }
  assert {
    condition = length(setintersection(toset(output.environment_names), toset([
      "AGENT_ID", "AGENT_DEFINITION_VERSION", "AGENT_DEFINITION_HASH", "PANASA_AGENT_ID", "PANASA_AGENT_PIN",
    ]))) == 0
    error_message = "No agent identity or pin on a shared tenant runtime."
  }
  assert {
    condition     = !contains(output.environment_names, "PANASA_ORCHESTRATOR_TEST_ACTIVATION")
    error_message = "H-6: no orchestrator test switch by default."
  }
  assert {
    condition = jsonencode(output.credential_parameters) == jsonencode([
      "/panasa/nonprod/tenants/synthetic-a/activation_anchors_secret_arn", # D16F F6
      # D16F F7.1 (F71-D1b): the F7 revocation secret is retired and no longer read
      "/panasa/nonprod/tenants/synthetic-a/runtime_control_secret_arn",
      "/panasa/nonprod/tenants/synthetic-a/runtime_db_secret_arn",
    ])
    error_message = "Credentials come from THIS tenant's parameters only."
  }
}

run "another_tenant_has_its_own_service_and_credentials" {
  command = plan
  variables {
    tenant_id = "synthetic-b"
  }
  assert {
    condition     = module.service.service_name == "panasa-nonprod-rt-tenant-synthetic-b"
    error_message = "A separate service per tenant."
  }
  assert {
    condition     = alltrue([for n in output.credential_parameters : startswith(n, "/panasa/nonprod/tenants/synthetic-b/")])
    error_message = "Tenant B never reads tenant A's credentials."
  }
}

run "an_agent_pin_is_refused" {
  command = plan
  variables {
    environment_variables = { AGENT_ID = "synthetic-faq" }
  }
  expect_failures = [var.environment_variables]
}

run "the_tenant_cannot_be_overridden" {
  command = plan
  variables {
    environment_variables = { TENANT_ID = "synthetic-b" }
  }
  expect_failures = [var.environment_variables]
}

run "limits_are_bounded" {
  command = plan
  variables {
    limits = { max_agents = 0 }
  }
  expect_failures = [var.limits]
}

run "the_tenant_connection_budget_is_set_and_bounded" {
  command = plan
  variables {
    limits = { db_max_connections = 12, db_acquire_timeout_seconds = 2.5 }
  }
  assert {
    condition = alltrue([
      for k in ["PANASA_TENANT_DB_MAX_CONNECTIONS", "PANASA_TENANT_DB_ACQUIRE_TIMEOUT_SECONDS"] :
      contains(output.environment_names, k)
    ])
    error_message = "The tenant's connection budget reaches the runtime."
  }
}

run "an_unbounded_connection_budget_is_refused" {
  command = plan
  variables {
    limits = { db_max_connections = 101 }
  }
  expect_failures = [var.limits]
}

run "a_zero_acquire_timeout_is_refused" {
  command = plan
  variables {
    limits = { db_acquire_timeout_seconds = 0 }
  }
  expect_failures = [var.limits]
}

run "an_approved_window_sets_the_switch_with_its_reference" {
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

# --- D16F-R3 (AR-1120-2, AR-1123-1): pull delivery -----------------------------------------------

run "control_delivery_reads_no_artifact_parameters_and_grants_no_artifact_access" {
  command = plan

  assert {
    condition = length(setintersection(toset(output.environment_names), toset([
      "PANASA_TENANT_DELIVERY", "PANASA_ARTIFACT_STORE", "PANASA_ARTIFACT_BUCKET",
    ]))) == 0
    error_message = "Control delivery (default) sets no artifact configuration."
  }
  assert {
    condition = jsonencode(output.credential_parameters) == jsonencode([
      "/panasa/nonprod/tenants/synthetic-a/activation_anchors_secret_arn", # D16F F6: always
      # D16F F7.1 (F71-D1b): no revocation secret (retired; the ledger is read instead)
      "/panasa/nonprod/tenants/synthetic-a/runtime_control_secret_arn",
      "/panasa/nonprod/tenants/synthetic-a/runtime_db_secret_arn",
    ])
    error_message = "Only the database and control credentials and the activation anchors are read by default."
  }
}

run "reconcile_delivery_reads_only_its_own_tenants_artifacts_and_key" {
  command = plan
  variables {
    artifact_delivery = "reconcile"
  }
  override_data {
    target = data.aws_ssm_parameter.platform["artifact_bucket"]
    values = { value = "panasa-nonprod-artifacts-111111111111" }
  }
  override_data {
    target = data.aws_ssm_parameter.tenant["artifact_kms_key_arn"]
    values = { value = "arn:aws:kms:eu-west-2:111111111111:key/synthetic-a-artifacts" }
  }

  assert {
    condition = alltrue([
      for k in ["PANASA_TENANT_DELIVERY", "PANASA_ARTIFACT_STORE", "PANASA_ARTIFACT_BUCKET", "PANASA_ARTIFACT_KMS_KEY_ARN"] :
      contains(output.environment_names, k)
    ])
    error_message = "Pull delivery configuration reaches the runtime."
  }
  assert {
    condition = one([
      for s in jsondecode(output.task_policy_json).Statement : s.Resource
      if s.Sid == "ReadOwnTenantArtifacts"
    ]) == "arn:aws:s3:::panasa-nonprod-artifacts-111111111111/tenants/synthetic-a/*"
    error_message = "Read access is limited to THIS tenant's prefix."
  }
  assert {
    condition = one([
      for s in jsondecode(output.task_policy_json).Statement : s.Condition.StringEquals["kms:EncryptionContext:panasa-tenant"]
      if s.Sid == "DecryptWithOwnTenantKey"
    ]) == "synthetic-a"
    error_message = "Decrypt only with this tenant's encryption context."
  }
  assert {
    # F7.1: s3:ListBucket now exists ONLY for the revocation ledger (own prefix, asserted next);
    # on the artifact bucket a runtime still never writes, deletes, lists or bypasses retention.
    condition = length(setintersection(
      toset(flatten([for s in jsondecode(output.task_policy_json).Statement : s.Action if s.Sid != "ListOwnTenantRevocationLedger"])),
      toset(["s3:PutObject", "s3:DeleteObject", "s3:ListBucket", "s3:BypassGovernanceRetention"])
    )) == 0
    error_message = "A runtime can never write, delete, list or bypass retention."
  }
  assert {
    condition = (
      one([for s in jsondecode(output.task_policy_json).Statement : s.Resource if s.Sid == "ListOwnTenantRevocationLedger"]) == "arn:aws:s3:::panasa-nonprod-revocation-ledger-222222222222" &&
      one([for s in jsondecode(output.task_policy_json).Statement : s.Condition.StringEquals["s3:prefix"] if s.Sid == "ListOwnTenantRevocationLedger"]) == "revocations/synthetic-a/"
    )
    error_message = "The only listing is the ledger bucket, own tenant prefix only (never the artifact bucket)."
  }
  assert {
    condition = one([
      for s in jsondecode(output.task_policy_json).Statement : s.Resource
      if s.Sid == "ReadArtifactBucketSafetySettings"
    ]) == "arn:aws:s3:::panasa-nonprod-artifacts-111111111111"
    error_message = "The start-up preflight can read THIS bucket's lock, versioning and encryption settings."
  }
}

run "activation_cannot_be_overridden_through_the_environment" {
  command = plan
  variables {
    environment_variables = { PANASA_TENANT_ACTIVATION = "signed" }
  }
  expect_failures = [var.environment_variables]
}

run "delivery_cannot_be_overridden_through_the_environment" {
  command = plan
  variables {
    environment_variables = { PANASA_TENANT_DELIVERY = "reconcile" }
  }
  expect_failures = [var.environment_variables]
}

# --- D16F F6 (AR-1124-1): signed activation is always on -----------------------------------

run "signed_activation_is_always_on_with_the_pinned_anchor_document" {
  command = plan

  assert {
    condition = alltrue([
      for k in ["PANASA_TENANT_ACTIVATION", "PANASA_AWS_ACTIVATIONS_TABLE", "PANASA_TRUST_ANCHORS_FILE", "PANASA_TRUST_ANCHORS_SHA256"] :
      contains(output.environment_names, k)
    ])
    error_message = "Every tenant runtime is configured for signed activation with the pinned anchor digest."
  }
  assert {
    condition     = contains(output.credential_parameters, "/panasa/nonprod/tenants/synthetic-a/activation_anchors_secret_arn")
    error_message = "The anchor document comes from THIS tenant's own secret."
  }
  assert {
    condition = one([
      for s in jsondecode(output.task_policy_json).Statement : s.Condition["ForAllValues:StringLike"]["dynamodb:LeadingKeys"]
      if s.Sid == "ReadOwnTenantActivations"
    ]) == ["TENANT#synthetic-a#AGENT#*"]
    error_message = "Activation reads are limited to THIS tenant's partition."
  }
  assert {
    condition = one([
      for s in jsondecode(output.task_policy_json).Statement : s.Action
      if s.Sid == "ReadOwnTenantActivations"
    ]) == ["dynamodb:GetItem"]
    error_message = "A runtime only reads activation records; it can never write one."
  }
}

run "the_anchor_digest_must_be_a_sha256" {
  command = plan
  variables {
    activation_anchor_sha256 = "not-a-digest"
  }
  expect_failures = [var.activation_anchor_sha256]
}

run "the_anchor_digest_cannot_be_overridden_through_the_environment" {
  command = plan
  variables {
    environment_variables = { PANASA_TRUST_ANCHORS_SHA256 = "3333333333333333333333333333333333333333333333333333333333333333" }
  }
  expect_failures = [var.environment_variables]
}

# --- D16F F7 (AR-1124-5): runtime revocation, explicit triggers, detective alarms ----------

run "runtime_revocation_is_always_configured_and_reads_only_its_own_document" {
  command = plan

  assert {
    condition = alltrue([
      for k in [
        "PANASA_TRUST_LEDGER_BUCKET", "PANASA_TRUST_LEDGER_BUCKET_OWNER", "PANASA_TRUST_REVOCATION_MAX_VALIDITY_SECONDS",
        "PANASA_TRUST_REVOCATION_POLL_SECONDS", "PANASA_TRUST_REVOCATION_MAX_STALE_SECONDS", "PANASA_TRUST_REVOCATION_MIN_SEQUENCE",
      ] :
      contains(output.environment_names, k)
    ])
    error_message = "Every tenant runtime polls its revocation ledger (F7.1: the ledger replaces the secret)."
  }
  assert {
    condition     = !contains(output.environment_names, "PANASA_TRUST_REVOCATIONS_ARN")
    error_message = "F71-D1b: the retired secret channel is never configured (never two authoritative sources)."
  }
  assert {
    condition     = length([for s in jsondecode(output.task_policy_json).Statement : s if contains(flatten([s.Action]), "secretsmanager:GetSecretValue")]) == 0
    error_message = "No read access to the retired revocation secret."
  }
  assert {
    condition = one([
      for s in jsondecode(output.task_policy_json).Statement : s.Resource
      if s.Sid == "ReadOwnTenantRevocationLedger"
    ]) == "arn:aws:s3:::panasa-nonprod-revocation-ledger-222222222222/revocations/synthetic-a/*"
    error_message = "The runtime reads ONLY its own tenant's ledger entries."
  }
  assert {
    condition = (
      one([for s in jsondecode(output.task_policy_json).Statement : s.Condition.StringEquals["s3:prefix"] if s.Sid == "ListOwnTenantRevocationLedger"]) == "revocations/synthetic-a/" &&
      one([for s in jsondecode(output.task_policy_json).Statement : s.Action if s.Sid == "ListOwnTenantRevocationLedger"]) == ["s3:ListBucket", "s3:ListBucketVersions"]
    )
    error_message = "Version listing only of its own tenant's prefix."
  }
  assert {
    condition = (
      one([for s in jsondecode(output.task_policy_json).Statement : s.Condition.StringLike["kms:EncryptionContext:aws:s3:arn"] if s.Sid == "DecryptOwnTenantRevocationLedgerViaS3"]) == "arn:aws:s3:::panasa-nonprod-revocation-ledger-222222222222/revocations/synthetic-a/*" &&
      one([for s in jsondecode(output.task_policy_json).Statement : s.Condition.StringEquals["kms:ViaService"] if s.Sid == "DecryptOwnTenantRevocationLedgerViaS3"]) == "s3.eu-west-2.amazonaws.com"
    )
    error_message = "The ledger key decrypts only via S3 and only its own tenant's objects."
  }
  assert {
    condition = length(setintersection(
      toset(flatten([for s in jsondecode(output.task_policy_json).Statement : s.Action])),
      toset(["s3:PutObject", "s3:DeleteObject", "s3:DeleteObjectVersion", "s3:BypassGovernanceRetention"])
    )) == 0
    error_message = "A runtime never writes or deletes ledger entries."
  }
  assert {
    condition     = length([for s in jsondecode(output.task_policy_json).Statement : s if s.Sid == "DecryptActivationTableThroughDynamoDb"]) == 0
    error_message = "No KMS grant with the AWS-managed activation-table key."
  }
}

run "a_customer_managed_activation_table_key_is_decrypted_only_through_dynamodb" {
  command = plan
  override_data {
    target = data.aws_ssm_parameter.platform["activation_table_kms_key_arn"]
    values = { value = "arn:aws:kms:eu-west-2:111111111111:key/activation-cmk" }
  }

  assert {
    condition = one([
      for s in jsondecode(output.task_policy_json).Statement : s.Condition.StringEquals["kms:ViaService"]
      if s.Sid == "DecryptActivationTableThroughDynamoDb"
    ]) == "dynamodb.eu-west-2.amazonaws.com"
    error_message = "The customer-managed key is usable only through DynamoDB."
  }
}

run "revocation_settings_outside_the_approved_limits_are_refused" {
  command = plan
  variables {
    revocation = { poll_seconds = 300, max_stale_seconds = 500 }
  }
  expect_failures = [var.revocation]
}

run "the_document_validity_bound_is_limited_to_one_hour_to_seven_days" {
  command = plan
  variables {
    revocation = { max_validity_seconds = 1209600 }
  }
  expect_failures = [var.revocation]
}

run "a_document_validity_below_an_hour_is_refused" {
  command = plan
  variables {
    revocation = { max_validity_seconds = 600 }
  }
  expect_failures = [var.revocation]
}

run "the_ledger_cannot_be_redirected_through_the_environment" {
  command = plan
  variables {
    environment_variables = { PANASA_TRUST_LEDGER_BUCKET = "attacker-bucket" }
  }
  expect_failures = [var.environment_variables]
}

run "the_validity_bound_cannot_be_overridden_through_the_environment" {
  command = plan
  variables {
    environment_variables = { PANASA_TRUST_REVOCATION_MAX_VALIDITY_SECONDS = "604800" }
  }
  expect_failures = [var.environment_variables]
}

run "the_stale_bound_cannot_exceed_an_hour" {
  command = plan
  variables {
    revocation = { max_stale_seconds = 7200 }
  }
  expect_failures = [var.revocation]
}

run "ecs_injected_variables_cannot_be_faked_or_blanked_through_the_environment" {
  command = plan
  variables {
    environment_variables = { AWS_EXECUTION_ENV = "" }
  }
  expect_failures = [var.environment_variables]
}

run "pin_only_cannot_be_permitted_through_the_environment" {
  command = plan
  variables {
    environment_variables = { PANASA_ALLOW_PIN_ONLY = "true" }
  }
  expect_failures = [var.environment_variables]
}

run "an_unsigned_start_and_failing_revocation_polls_raise_alarms" {
  command = plan

  assert {
    condition     = strcontains(aws_cloudwatch_log_metric_filter.unsigned_start.pattern, "$.mode != \"signed\"") && strcontains(aws_cloudwatch_log_metric_filter.unsigned_start.pattern, "tenant_host.activation_mode")
    error_message = "The runtime's start-up line is watched for any mode other than signed."
  }
  assert {
    condition     = aws_cloudwatch_metric_alarm.unsigned_start.threshold == 0 && aws_cloudwatch_metric_alarm.unsigned_start.alarm_actions == toset(["arn:aws:sns:eu-west-2:111111111111:panasa-nonprod-alarms"])
    error_message = "Any unsigned start alarms."
  }
  assert {
    condition     = strcontains(aws_cloudwatch_log_metric_filter.revocation_poll_failed.pattern, "trust.revocation_poll.failed")
    error_message = "Failing revocation polls are watched."
  }
}
