# K-1 customer signing keys (D16-C, 2026-11-11). PREPARED, NOT APPLIED: no AWS account is
# targeted and no state exists. Applying it needs separate approval, and PV-K1
# (panasa_providers_aws.pv_k1) must pass in the target account afterwards.
#
# One asymmetric KMS key per (purpose, tenant, environment), created in the CUSTOMER account.
# Each key's policy binds it to exactly one signing principal, one signing algorithm and one
# message type; every other principal, algorithm, message type and account is explicitly
# denied (an explicit Deny cannot be overridden by any IAM policy in the account). Approval
# items (activation, revocation, checkpoint, delivery manifest) are signed by the customer
# approval system role; operator assertions by the Factory task role; the two can never be the
# same role (precondition). Trust documents (K2-D1) are signed by a third role, the customer
# trust signer, which can never be an SSM writer (precondition and the k2_trust SCP). Grants
# are denied. Asymmetric keys have no automatic rotation: rotation is a new key (K-1 runbook).

terraform {
  required_version = ">= 1.6"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 6.0"
    }
  }
}

data "aws_caller_identity" "current" {}

locals {
  profiles = {
    ECDSA_P256_SHA256 = { key_spec = "ECC_NIST_P256", signing_algorithm = "ECDSA_SHA_256", message_type = "DIGEST" }
    ED25519           = { key_spec = "ECC_NIST_EDWARDS25519", signing_algorithm = "ED25519_SHA_512", message_type = "RAW" }
  }
  approval_purposes = ["activation", "activation_revocation", "revocation_checkpoint", "delivery_manifest"]
  signer_for = {
    for k, v in var.signing_keys : k => (
      v.purpose == "operator_assertion" ? var.factory_signer_role_arn : (
        v.purpose == "trust_document" ? var.trust_signer_role_arn : var.approval_signer_role_arn
      )
    )
  }
  signer_roles = [var.factory_signer_role_arn, var.approval_signer_role_arn, var.trust_signer_role_arn]
}

resource "aws_kms_key" "signing" {
  for_each = var.signing_keys

  description              = "Panasa ${each.value.purpose} signing key ${each.key} (${each.value.tenant_id}/${each.value.environment})"
  key_usage                = "SIGN_VERIFY"
  customer_master_key_spec = local.profiles[each.value.algorithm].key_spec
  multi_region             = false
  enable_key_rotation      = false
  deletion_window_in_days  = 30
  is_enabled               = true

  policy = templatefile("${path.module}/policies/signing_key_policy.json.tpl", {
    account_id             = data.aws_caller_identity.current.account_id
    signer_role_arn        = local.signer_for[each.key]
    signing_algorithm      = local.profiles[each.value.algorithm].signing_algorithm
    message_type           = local.profiles[each.value.algorithm].message_type
    key_admin_role_arns    = jsonencode(var.key_admin_role_arns)
    public_key_reader_arns = jsonencode(var.public_key_reader_arns)
  })

  tags = merge(var.tags, {
    "panasa:purpose"     = each.value.purpose
    "panasa:tenant"      = each.value.tenant_id
    "panasa:environment" = each.value.environment
    "panasa:key-id"      = each.key
  })

  lifecycle {
    precondition {
      condition     = contains(concat(local.approval_purposes, ["operator_assertion", "trust_document"]), each.value.purpose)
      error_message = "Unknown signing purpose."
    }
    precondition {
      condition     = each.value.purpose != "operator_assertion" || each.value.algorithm == "ED25519"
      error_message = "Operator assertions (pa1) are Ed25519 only (K-1)."
    }
    precondition {
      condition     = each.value.purpose == "operator_assertion" || each.value.algorithm == "ECDSA_P256_SHA256"
      error_message = "K1-D1: approval items and trust documents are ECDSA P-256 only."
    }
    precondition {
      condition     = length(distinct(local.signer_roles)) == 3
      error_message = "The Factory, the approval system and the trust signer must be three different roles."
    }
    precondition {
      condition     = length(setintersection(toset(local.signer_roles), toset(var.ssm_writer_role_arns))) == 0
      error_message = "K2-D1: no SSM writer (the trust publisher) may hold a signing role."
    }
    precondition {
      condition     = !contains(var.key_admin_role_arns, local.signer_for[each.key])
      error_message = "A signing role must not administer its own key."
    }
  }
}
