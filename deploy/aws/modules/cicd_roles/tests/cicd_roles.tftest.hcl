# D16F F7.1 (AR-1124-9, F71-D7): pipeline roles (terraform test, MOCKED provider; renders the
# policy templates only — nothing applied, no real IAM evaluation).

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
  mock_data "aws_iam_policy_document" {
    defaults = {
      json = "{\"Version\":\"2012-10-17\",\"Statement\":[]}"
    }
  }
}

variables {
  environment       = "nonprod"
  kind              = "workload"
  github_repository = "example/panasa"
  state_bucket_arn  = "arn:aws:s3:::panasa-nonprod-tfstate-111111111111"
  state_key_prefix  = "nonprod/"
  state_kms_key_arn = "arn:aws:kms:eu-west-2:111111111111:key/state"
}

run "the_apply_role_creates_the_f6_f7_resources_only_on_named_resources" {
  command = apply

  assert {
    condition = alltrue([
      for a in ["dynamodb:CreateTable", "dynamodb:UpdateTable", "events:PutRule", "events:PutTargets", "logs:PutMetricFilter", "ecr:SetRepositoryPolicy"] :
      length([for s in jsondecode(output.rendered_policies.apply).Statement : s if s.Effect == "Allow" && contains(flatten([s.Action]), a)]) == 1
    ])
    error_message = "Each F6/F7 action is granted by exactly one statement."
  }
  assert {
    condition = alltrue(flatten([
      for s in jsondecode(output.rendered_policies.apply).Statement : [
        for r in flatten([s.Resource]) : r != "*" && (
          startswith(r, "arn:aws:dynamodb:eu-west-2:111111111111:table/panasa-nonprod-") ||
          startswith(r, "arn:aws:events:eu-west-2:111111111111:rule/panasa-nonprod-") ||
          startswith(r, "arn:aws:events:us-east-1:111111111111:rule/panasa-nonprod-") ||
          r == "arn:aws:logs:eu-west-2:111111111111:log-group:/panasa/nonprod/*" ||
          r == "arn:aws:ecr:eu-west-2:111111111111:repository/panasa/nonprod/*"
        )
      ] if s.Effect == "Allow" && length(setintersection(toset(flatten([s.Action])), toset(["dynamodb:CreateTable", "events:PutRule", "logs:PutMetricFilter", "ecr:SetRepositoryPolicy"]))) > 0
    ]))
    error_message = "The new actions are never unrestricted: named panasa-<env> resources only."
  }
  assert {
    condition     = length([for s in jsondecode(output.rendered_policies.apply).Statement : s if s.Effect == "Allow" && contains(flatten([s.Action]), "events:PutRule") && s.Resource == "*"]) == 0
    error_message = "EventBridge rules are never granted on every resource."
  }
}

run "the_apply_role_still_cannot_create_or_attach_managed_policies" {
  command = apply

  assert {
    condition = alltrue([
      for a in ["iam:CreatePolicy", "iam:AttachRolePolicy", "iam:DeleteRolePermissionsBoundary"] :
      contains(one([for s in jsondecode(output.rendered_policies.apply).Statement : s.Action if s.Sid == "NeverRemoveBoundaries"]), a)
    ])
    error_message = "NeverRemoveBoundaries keeps denying CreatePolicy/AttachRolePolicy."
  }
  assert {
    condition     = length([for s in jsondecode(output.rendered_policies.apply).Statement : s if s.Effect == "Allow" && length(setintersection(toset(flatten([s.Action])), toset(["iam:CreatePolicy", "iam:AttachRolePolicy"]))) > 0]) == 0
    error_message = "No statement allows managed-policy creation or attachment."
  }
}

run "the_workload_apply_role_cannot_change_trust_resource_policies" {
  command = apply

  assert {
    condition = length([
      for s in jsondecode(output.rendered_policies.apply).Statement : s
      if s.Effect == "Allow" && length(setintersection(toset(flatten([s.Action])), toset([
        "dynamodb:PutResourcePolicy", "dynamodb:DeleteResourcePolicy", "secretsmanager:PutResourcePolicy", "secretsmanager:DeleteResourcePolicy",
      ]))) > 0
    ]) == 0
    error_message = "The workload apply role has no resource-policy action at all."
  }
  assert {
    condition = alltrue([
      for a in ["dynamodb:PutResourcePolicy", "secretsmanager:PutResourcePolicy"] :
      contains(one([for s in jsondecode(output.rendered_policies.apply).Statement : s.Action if s.Sid == "TrustResourcePoliciesOnlyBySecurityBootstrap" && s.Effect == "Deny"]), a)
    ])
    error_message = "Resource-policy changes on the trust resources are explicitly denied."
  }
  assert {
    condition = (
      contains(one([for s in jsondecode(output.rendered_policies.apply).Statement : s.Action if s.Sid == "TrustKeyPoliciesOnlyBySecurityBootstrap" && s.Effect == "Deny"]), "kms:PutKeyPolicy") &&
      one([for s in jsondecode(output.rendered_policies.apply).Statement : s.Condition.StringEquals["aws:ResourceTag/panasa:purpose"] if s.Sid == "TrustKeyPoliciesOnlyBySecurityBootstrap"]) == ["activation-records", "revocation-ledger"]
    )
    error_message = "Key-policy changes on the activation-table and ledger keys are denied to the pipeline."
  }
}

run "the_security_bootstrap_policy_is_separate_and_scoped_to_trust_resources" {
  command = apply

  assert {
    condition     = length(aws_iam_role.security_bootstrap) == 0 && output.security_bootstrap_role_arn == null
    error_message = "No security-bootstrap role unless the customer names its principals."
  }
  assert {
    condition = alltrue(flatten([
      for s in jsondecode(output.rendered_policies.security_bootstrap).Statement : [
        for r in flatten([s.Resource]) : r == "arn:aws:dynamodb:eu-west-2:111111111111:table/panasa-nonprod-activations" || startswith(r, "arn:aws:secretsmanager:eu-west-2:111111111111:secret:panasa/nonprod/tenants/")
      ] if s.Sid == "TrustResourcePoliciesOnTheNamedTrustResources"
    ]))
    error_message = "Resource policies only on the named trust resources."
  }
  assert {
    condition     = contains(one([for s in jsondecode(output.rendered_policies.security_bootstrap).Statement : s.Action if s.Sid == "NoEscalation"]), "iam:*")
    error_message = "The bootstrap role cannot touch IAM (no self-escalation)."
  }
  assert {
    condition     = contains(one([for s in jsondecode(output.rendered_policies.security_bootstrap).Statement : s.Action if s.Sid == "NeverHandlesTrustContent"]), "secretsmanager:PutSecretValue")
    error_message = "The bootstrap role never writes trust documents or activation records."
  }
}

run "a_named_customer_principal_gets_the_security_bootstrap_role" {
  command = apply
  variables {
    security_bootstrap_principal_arns = ["arn:aws:iam::111111111111:role/customer-security-admin"]
  }

  assert {
    condition     = aws_iam_role.security_bootstrap[0].name == "panasa-nonprod-cicd-security-bootstrap"
    error_message = "The role sits under the pipeline prefix the workload apply role may never touch."
  }
  assert {
    condition     = aws_iam_role_policy.security_bootstrap[0].policy == output.rendered_policies.security_bootstrap
    error_message = "The role carries the security-bootstrap policy."
  }
}

run "a_wildcard_security_bootstrap_principal_is_refused" {
  command = plan
  variables {
    security_bootstrap_principal_arns = ["*"]
  }
  expect_failures = [var.security_bootstrap_principal_arns]
}
