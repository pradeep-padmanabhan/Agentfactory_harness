# D16F F6/F7 (AR-1124-1, AR-1124-5): activation trust (terraform test, MOCKED provider; nothing
# applied, no real IAM/KMS evaluation).

mock_provider "aws" {
  mock_data "aws_caller_identity" {
    defaults = {
      account_id = "111111111111"
    }
  }
  mock_data "aws_region" {
    defaults = {
      region = "eu-west-2"
    }
  }
  mock_resource "aws_dynamodb_table" {
    defaults = {
      arn = "arn:aws:dynamodb:eu-west-2:111111111111:table/panasa-nonprod-activations"
    }
  }
  mock_resource "aws_secretsmanager_secret" {
    defaults = {
      arn = "arn:aws:secretsmanager:eu-west-2:111111111111:secret:panasa/nonprod/tenants/mocked-AbCdEf"
    }
  }
  mock_resource "aws_kms_key" {
    defaults = {
      arn = "arn:aws:kms:eu-west-2:111111111111:key/created-activation-key"
    }
  }
}

variables {
  environment                = "nonprod"
  tenants                    = ["synthetic-a", "synthetic-b"]
  secrets_kms_key_arn        = "arn:aws:kms:eu-west-2:111111111111:key/secrets"
  activation_writer_role_arn = "arn:aws:iam::111111111111:role/customer-approval-writer"
  trust_publisher_role_arn   = "arn:aws:iam::111111111111:role/customer-trust-publisher"
  break_glass_role_arn       = "arn:aws:iam::111111111111:role/break-glass"
  alarm_topic_arn            = "arn:aws:sns:eu-west-2:111111111111:panasa-nonprod-alarms"
  break_glass_mechanism      = "iam_user_mfa"
}

# --- F7-D1: encryption --------------------------------------------------------------------

run "the_default_is_the_aws_managed_key_set_explicitly" {
  command = plan

  assert {
    condition     = aws_dynamodb_table.activations.server_side_encryption[0].enabled == true
    error_message = "Encryption is explicit (enabled), never the AWS-owned default."
  }
  assert {
    condition     = output.table_kms_key_arn == null
    error_message = "No key ARN: the AWS-managed aws/dynamodb key (approved for non-production)."
  }
  assert {
    condition     = length(aws_kms_key.activation_table) == 0
    error_message = "No key is created unless asked."
  }
}

run "a_supplied_customer_managed_key_is_used" {
  command = plan
  variables {
    activation_table_kms_key_arn  = "arn:aws:kms:eu-west-2:111111111111:key/customer-cmk"
    require_customer_managed_keys = true
  }

  assert {
    condition     = aws_dynamodb_table.activations.server_side_encryption[0].kms_key_arn == "arn:aws:kms:eu-west-2:111111111111:key/customer-cmk"
    error_message = "The customer's key encrypts the table."
  }
}

run "enterprise_enforcement_refuses_the_aws_managed_key" {
  command = plan
  variables {
    require_customer_managed_keys = true
  }
  expect_failures = [aws_dynamodb_table.activations]
}

run "a_supplied_key_and_a_created_key_are_exclusive" {
  command = plan
  variables {
    activation_table_kms_key_arn = "arn:aws:kms:eu-west-2:111111111111:key/customer-cmk"
    create_activation_table_key  = true
  }
  expect_failures = [aws_dynamodb_table.activations]
}

run "a_created_key_is_dedicated_to_dynamodb_and_this_table" {
  command = apply
  variables {
    create_activation_table_key     = true
    require_customer_managed_keys   = true
    tenant_runtime_role_arn_pattern = "arn:aws:iam::111111111111:role/panasa-nonprod-rt-tenant-*"
  }

  assert {
    condition     = aws_kms_key.activation_table[0].enable_key_rotation == true
    error_message = "Rotation is on."
  }
  assert {
    condition = one([
      for s in jsondecode(aws_kms_key.activation_table[0].policy).Statement : s.Condition.StringEquals["kms:ViaService"]
      if s.Sid == "UseThroughDynamoDbForTheActivationTableOnly"
    ]) == "dynamodb.eu-west-2.amazonaws.com"
    error_message = "The key is usable only through DynamoDB."
  }
  assert {
    condition = one([
      for s in jsondecode(aws_kms_key.activation_table[0].policy).Statement : s.Condition.StringEquals["kms:EncryptionContext:aws:dynamodb:tableName"]
      if s.Sid == "UseThroughDynamoDbForTheActivationTableOnly"
    ]) == "panasa-nonprod-activations"
    error_message = "The key is usable only for the activation table."
  }
  assert {
    condition     = output.table_kms_key_arn == aws_kms_key.activation_table[0].arn
    error_message = "The created key encrypts the table."
  }
}

# --- writer-only table, two-party trust, break-glass --------------------------------------

run "only_the_customer_approval_system_writes_records" {
  command = apply

  assert {
    condition = one([
      for s in jsondecode(output.table_policy_json).Statement : s.Condition.ArnNotEquals["aws:PrincipalArn"]
      if s.Sid == "OnlyTheCustomerApprovalSystemWrites"
    ]) == ["arn:aws:iam::111111111111:role/customer-approval-writer", "arn:aws:iam::111111111111:role/break-glass"]
    error_message = "Every other principal is denied every write."
  }
}

run "each_tenant_has_anchor_and_revocation_documents_written_only_by_the_publisher" {
  command = apply

  assert {
    condition     = keys(output.revocations_secret_arns) == ["synthetic-a", "synthetic-b"] && keys(output.anchors_secret_arns) == ["synthetic-a", "synthetic-b"]
    error_message = "One anchor and one revocation document per active tenant."
  }
  assert {
    condition = one([
      for s in jsondecode(output.secret_policy_json).Statement : s.Condition.ArnNotEquals["aws:PrincipalArn"]
      if s.Sid == "OnlyTheCustomerTrustPublisherChangesTheDocument"
    ]) == ["arn:aws:iam::111111111111:role/customer-trust-publisher", "arn:aws:iam::111111111111:role/break-glass"]
    error_message = "Only the trust publisher (or break-glass) writes a document; never the deployer, Factory or runtime."
  }
  assert {
    condition = contains(one([
      for s in jsondecode(output.secret_policy_json).Statement : s.Action
      if s.Sid == "OnlyTheCustomerTrustPublisherChangesTheDocument"
    ]), "secretsmanager:UpdateSecretVersionStage")
    error_message = "Restoring an older document version (version stage change) is publisher/break-glass only."
  }
}

run "break_glass_is_restricted_time_limited_and_audited" {
  command = apply

  assert {
    condition = alltrue([
      for p in [jsondecode(output.secret_policy_json), jsondecode(output.table_policy_json)] :
      length([for s in p.Statement : s if contains(["BreakGlassNeedsMfa", "BreakGlassSessionIsTimeLimited"], s.Sid)]) == 2
    ])
    error_message = "Break-glass writes need MFA, and a recent one, on the secrets and the table."
  }
  assert {
    condition = one([
      for s in jsondecode(output.secret_policy_json).Statement : s.Condition.NumericGreaterThanIfExists["aws:MultiFactorAuthAge"]
      if s.Sid == "BreakGlassSessionIsTimeLimited"
    ]) == "3600"
    error_message = "Break-glass sessions are limited to one hour by default."
  }
  assert {
    condition     = jsondecode(aws_cloudwatch_event_rule.break_glass_assumed.event_pattern).detail.requestParameters.roleArn == ["arn:aws:iam::111111111111:role/break-glass"]
    error_message = "Every assumption of the break-glass role raises an alarm."
  }
  assert {
    condition     = aws_cloudwatch_event_target.break_glass_assumed.arn == "arn:aws:sns:eu-west-2:111111111111:panasa-nonprod-alarms"
    error_message = "The alarm goes to the alarm topic."
  }
}

# --- F7.1 (AR-1124-9, F71-D6): break-glass identity mechanism -----------------------------------

run "identity_center_break_glass_uses_no_mfa_keys_but_needs_an_attributable_identity" {
  command = apply
  variables {
    break_glass_mechanism = "identity_center"
    break_glass_role_arn  = "arn:aws:iam::111111111111:role/aws-reserved/sso.amazonaws.com/eu-west-2/AWSReservedSSO_PanasaBreakGlass_0123456789abcdef"
  }

  assert {
    condition = alltrue([
      for p in [output.secret_policy_json, output.table_policy_json] :
      !strcontains(p, "aws:MultiFactorAuth")
    ])
    error_message = "No MFA condition keys on federated sessions (absent there: they would lock break-glass out)."
  }
  assert {
    condition = alltrue([
      for p in [jsondecode(output.secret_policy_json), jsondecode(output.table_policy_json)] :
      one([for s in p.Statement : s.Condition.Null if s.Sid == "BreakGlassNeedsAnAttributableIdentity"]) == {
        "aws:SourceIdentity"                        = "true"
        "aws:PrincipalTag/PanasaBreakGlassOperator" = "true"
      }
    ])
    error_message = "A break-glass write without a source identity and without the identity tag is denied."
  }
  assert {
    condition     = one([for s in jsondecode(output.table_policy_json).Statement : s.Condition.ArnEquals["aws:PrincipalArn"] if s.Sid == "BreakGlassNeedsAnAttributableIdentity"]) == var.break_glass_role_arn
    error_message = "The condition applies to the break-glass role only."
  }
  assert {
    condition     = jsondecode(aws_cloudwatch_event_rule.break_glass_assumed.event_pattern).detail.requestParameters.roleArn == [var.break_glass_role_arn]
    error_message = "Break-glass assumption stays alarmed in Identity Center mode."
  }
  assert {
    condition = length([
      for s in jsondecode(output.secret_policy_json).Statement : s
      if contains(["BreakGlassNeedsMfa", "BreakGlassSessionIsTimeLimited"], s.Sid)
    ]) == 0
    error_message = "The IAM-user MFA statements are not used in Identity Center mode."
  }
}

run "the_break_glass_mechanism_is_required_and_validated" {
  command = plan
  variables {
    break_glass_mechanism = "saml_without_conditions"
  }
  expect_failures = [var.break_glass_mechanism]
}

# --- F7.1 (F71-D7): trust resource policies by the customer's security-bootstrap role ---------

run "security_bootstrap_mode_creates_no_resource_policy_but_outputs_the_documents" {
  command = apply
  variables {
    trust_resource_policies_managed_by = "security_bootstrap"
  }

  assert {
    condition     = length(aws_dynamodb_resource_policy.activations) == 0 && length(aws_secretsmanager_secret_policy.tenant_activation_anchors) == 0 && length(aws_secretsmanager_secret_policy.tenant_trust_revocations) == 0
    error_message = "The workload stack applies no trust resource policy (it is denied them)."
  }
  assert {
    condition = (
      length([for s in jsondecode(output.table_policy_json).Statement : s if s.Sid == "OnlyTheCustomerApprovalSystemWrites"]) == 1 &&
      length([for s in jsondecode(output.secret_policy_json).Statement : s if s.Sid == "OnlyTheCustomerTrustPublisherChangesTheDocument"]) == 1
    )
    error_message = "The documents are output for the security-bootstrap role."
  }
}

run "this_stack_mode_applies_the_documents" {
  command = apply

  assert {
    condition     = aws_dynamodb_resource_policy.activations[0].policy == output.table_policy_json && alltrue([for p in aws_secretsmanager_secret_policy.tenant_activation_anchors : p.policy == output.secret_policy_json])
    error_message = "Default mode applies exactly the output documents."
  }
}

run "break_glass_sessions_cannot_be_longer_than_an_hour" {
  command = plan
  variables {
    break_glass_max_session_seconds = 7200
  }
  expect_failures = [var.break_glass_max_session_seconds]
}

# --- decommissioning ----------------------------------------------------------------------

run "a_decommissioned_tenant_keeps_its_secrets_but_is_no_longer_published" {
  command = apply
  variables {
    tenants                = ["synthetic-a"]
    decommissioned_tenants = ["synthetic-b"]
  }

  assert {
    condition     = contains(keys(aws_secretsmanager_secret.tenant_activation_anchors), "synthetic-b") && contains(keys(aws_secretsmanager_secret.tenant_trust_revocations), "synthetic-b")
    error_message = "A decommissioned tenant's documents are retained until break-glass removal."
  }
  assert {
    condition     = keys(output.anchors_secret_arns) == ["synthetic-a"] && keys(output.revocations_secret_arns) == ["synthetic-a"]
    error_message = "No runtime is pointed at a decommissioned tenant's documents."
  }
}

run "a_tenant_cannot_be_both_active_and_decommissioned" {
  command = plan
  variables {
    decommissioned_tenants = ["synthetic-a"]
  }
  expect_failures = [var.decommissioned_tenants]
}
