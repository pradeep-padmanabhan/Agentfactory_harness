# K-2 trust distribution (D16-C D-1, 2026-11-10). PREPARED, NOT APPLIED: no AWS account is
# targeted and no state exists. Applying it needs separate approval (D-1) and PV-K1.
#
# One SSM parameter per deployment holds the operator-assertion trust document v2 (public
# keys only; integrity-critical). A customer-controlled publisher role is the ONLY writer;
# workloads (runtimes, Decision Authority) get read access to exactly that parameter and are
# explicitly denied every write. The signed document's own `version` (not the SSM parameter
# version) is what workloads trust for monotonicity, so an SSM history rollback is refused by
# the reader (`trust_v2.TrustCache`).

terraform {
  required_version = ">= 1.6"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 6.0" # D16F B7-D: aligned with every other stack (6.73.0 locked)
    }
  }
}

locals {
  parameter_name = "/panasa/${var.deployment}/operator-assertion-trust"
  parameter_arn  = "arn:${data.aws_partition.current.partition}:ssm:${data.aws_region.current.region}:${data.aws_caller_identity.current.account_id}:parameter${local.parameter_name}"
}

data "aws_partition" "current" {}
data "aws_region" "current" {}
data "aws_caller_identity" "current" {}

resource "aws_ssm_parameter" "trust" {
  name        = local.parameter_name
  description = "Panasa operator-assertion trust document v2 (public keys only)"
  type        = "String" # public content; integrity comes from the IAM below and the document's version rules
  tier        = "Standard"
  # The publisher writes the real document; Terraform only creates the parameter.
  value = jsonencode({ format = "panasa.operator-assertion-trust.v2", placeholder = true })
  tags  = var.tags

  lifecycle {
    ignore_changes = [value]
  }
}

# --- the customer-controlled trust publisher -------------------------------------------

resource "aws_iam_role" "publisher" {
  name = "panasa-${var.deployment}-trust-publisher"
  assume_role_policy = templatefile("${path.module}/policies/publisher_trust.json.tpl", {
    publisher_principal_arns = jsonencode(var.publisher_principal_arns)
  })
  max_session_duration = 3600
  tags                 = var.tags
}

resource "aws_iam_role_policy" "publisher" {
  name = "publish-trust-document"
  role = aws_iam_role.publisher.id
  policy = templatefile("${path.module}/policies/publisher.json.tpl", {
    parameter_arn    = local.parameter_arn
    signing_key_arns = jsonencode(var.signing_key_arns)
  })
}

# --- workloads: read exactly the parameter, never write ----------------------------------

resource "aws_iam_policy" "workload_read" {
  name = "panasa-${var.deployment}-trust-read"
  policy = templatefile("${path.module}/policies/workload_read.json.tpl", {
    parameter_arn = local.parameter_arn
  })
  tags = var.tags
}

resource "aws_iam_role_policy_attachment" "workload_read" {
  for_each   = toset(var.workload_role_names)
  role       = each.value
  policy_arn = aws_iam_policy.workload_read.arn
}
