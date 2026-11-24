# D16F F7-D2 L3 (AR-1124-5): image repositories accept writes only from the pipeline and
# break-glass (terraform test, MOCKED provider; nothing applied).

mock_provider "aws" {}

variables {
  environment         = "nonprod"
  kms_key_arn         = "arn:aws:kms:eu-west-2:111111111111:key/ecr"
  push_principal_arns = ["arn:aws:iam::111111111111:role/panasa-nonprod-cicd-apply", "arn:aws:iam::111111111111:role/break-glass"]
}

run "tags_are_immutable_and_only_the_pipeline_writes_images" {
  command = apply

  assert {
    condition     = alltrue([for r in aws_ecr_repository.this : r.image_tag_mutability == "IMMUTABLE"])
    error_message = "Tags are immutable (deployments use digests)."
  }
  assert {
    condition = alltrue([
      for p in values(output.repository_policies) :
      contains(jsondecode(p).Statement[0].Action, "ecr:PutImage") &&
      jsonencode(jsondecode(p).Statement[0].Condition.ArnNotLike["aws:PrincipalArn"]) == jsonencode(var.push_principal_arns)
    ])
    error_message = "Every repository denies image writes to everyone but the pipeline and break-glass."
  }
  assert {
    condition     = length(output.repository_policies) == length(aws_ecr_repository.this)
    error_message = "Every repository has the policy."
  }
}

run "the_push_restriction_is_mandatory" {
  command = plan
  variables {
    push_principal_arns = []
  }
  expect_failures = [var.push_principal_arns]
}
