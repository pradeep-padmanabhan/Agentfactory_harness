# K-2 trust distribution: mocked plan test (D16F B7-D, 2026-11-30). No AWS access.
#
# Pins everything the provider-6 alignment must keep equivalent:
# - the parameter (name, type, tier, placeholder value);
# - the exact parameter ARN in every policy;
# - the publisher's allow and deny statements and its trust policy;
# - the workload read and deny statements;
# - one read attachment per workload role.
#
# The same assertions passed under provider 5.100.0 before the change and 6.73.0 after it
# (evidence: docs/architecture/evidence/d16f/b7/terraform/). The region is supplied through
# `region`, the provider-6 attribute that replaces the deprecated `name`.

mock_provider "aws" {
  override_data {
    target = data.aws_partition.current
    values = { partition = "aws" }
  }
  override_data {
    target = data.aws_region.current
    values = { region = "eu-west-2" }
  }
  override_data {
    target = data.aws_caller_identity.current
    values = { account_id = "123456789012" }
  }
}

variables {
  deployment               = "nonprod"
  publisher_principal_arns = ["arn:aws:iam::123456789012:role/customer-key-admin"]
  signing_key_arns         = ["arn:aws:kms:eu-west-2:123456789012:key/11111111-2222-3333-4444-555555555555"]
  workload_role_names      = ["panasa-nonprod-decision-authority-task", "panasa-nonprod-control-plane-task"]
}

run "trust_distribution_is_unchanged" {
  command = plan

  assert {
    condition     = local.parameter_arn == "arn:aws:ssm:eu-west-2:123456789012:parameter/panasa/nonprod/operator-assertion-trust"
    error_message = "the parameter ARN must be built from partition, region and account exactly as before"
  }
  assert {
    condition = (
      aws_ssm_parameter.trust.name == "/panasa/nonprod/operator-assertion-trust"
      && aws_ssm_parameter.trust.type == "String"
      && aws_ssm_parameter.trust.tier == "Standard"
      && jsondecode(aws_ssm_parameter.trust.value) == { format = "panasa.operator-assertion-trust.v2", placeholder = true }
    )
    error_message = "the trust parameter changed"
  }
  assert {
    condition = jsonencode(jsondecode(aws_iam_role_policy.publisher.policy)) == jsonencode({
      Version = "2012-10-17"
      Statement = [
        { Sid = "WriteTheTrustDocument", Effect = "Allow", Action = ["ssm:PutParameter", "ssm:GetParameter", "ssm:GetParameterHistory"], Resource = local.parameter_arn },
        { Sid = "ReadSigningPublicKeys", Effect = "Allow", Action = ["kms:GetPublicKey", "kms:DescribeKey"], Resource = var.signing_key_arns },
        { Sid = "AnSsmWriterNeverSigns", Effect = "Deny", Action = ["kms:Sign", "kms:CreateGrant", "kms:PutKeyPolicy"], Resource = "*" },
      ]
    })
    error_message = "the publisher policy changed"
  }
  assert {
    condition = jsonencode(jsondecode(aws_iam_role.publisher.assume_role_policy)) == jsonencode({
      Version   = "2012-10-17"
      Statement = [{ Sid = "CustomerKeyAdministrationOnly", Effect = "Allow", Principal = { AWS = var.publisher_principal_arns }, Action = "sts:AssumeRole" }]
    })
    error_message = "the publisher trust policy changed"
  }
  assert {
    condition     = aws_iam_role.publisher.name == "panasa-nonprod-trust-publisher" && aws_iam_role.publisher.max_session_duration == 3600
    error_message = "the publisher role changed"
  }
  assert {
    condition = jsonencode(jsondecode(aws_iam_policy.workload_read.policy)) == jsonencode({
      Version = "2012-10-17"
      Statement = [
        { Sid = "ReadTheTrustDocument", Effect = "Allow", Action = "ssm:GetParameter", Resource = local.parameter_arn },
        { Sid = "NeverWriteTrust", Effect = "Deny", Action = ["ssm:PutParameter", "ssm:DeleteParameter", "ssm:DeleteParameters", "ssm:LabelParameterVersion", "ssm:UnlabelParameterVersion", "ssm:AddTagsToResource", "ssm:RemoveTagsFromResource"], Resource = "*" },
        { Sid = "NeverSign", Effect = "Deny", Action = ["kms:Sign", "kms:CreateKey", "kms:ScheduleKeyDeletion", "kms:DisableKey"], Resource = "*" },
      ]
    })
    error_message = "the workload read policy changed"
  }
  assert {
    condition     = length(aws_iam_role_policy_attachment.workload_read) == 2
    error_message = "one read attachment per workload role"
  }
}
