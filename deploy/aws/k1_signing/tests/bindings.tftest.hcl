# Offline checks of the K-1 key bindings (terraform test with a MOCKED provider: no AWS
# credentials, no API call, nothing created). Run: terraform init -backend=false; terraform test

mock_provider "aws" {
  mock_data "aws_caller_identity" {
    defaults = {
      account_id = "111122223333"
    }
  }
}

variables {
  approval_signer_role_arn = "arn:aws:iam::111122223333:role/customer-approval-system"
  factory_signer_role_arn  = "arn:aws:iam::111122223333:role/panasa-factory-task"
  trust_signer_role_arn    = "arn:aws:iam::111122223333:role/customer-trust-signer"
  ssm_writer_role_arns     = ["arn:aws:iam::111122223333:role/panasa-acme-trust-publisher"]
  key_admin_role_arns      = ["arn:aws:iam::111122223333:role/customer-key-admin"]
  public_key_reader_arns   = ["arn:aws:iam::111122223333:role/panasa-acme-trust-publisher"]
  signing_keys = {
    "chk-tenant-a-prod" = { purpose = "revocation_checkpoint", tenant_id = "tenant-a", environment = "production", algorithm = "ECDSA_P256_SHA256" }
    "oa-tenant-a-prod"  = { purpose = "operator_assertion", tenant_id = "tenant-a", environment = "production", algorithm = "ED25519" }
    "td-tenant-a-prod"  = { purpose = "trust_document", tenant_id = "tenant-a", environment = "production", algorithm = "ECDSA_P256_SHA256" }
  }
}

run "the_approved_split_plans" {
  command = plan

  assert {
    condition     = aws_kms_key.signing["chk-tenant-a-prod"].customer_master_key_spec == "ECC_NIST_P256"
    error_message = "Approval keys are ECDSA P-256."
  }
  assert {
    condition     = aws_kms_key.signing["oa-tenant-a-prod"].customer_master_key_spec == "ECC_NIST_EDWARDS25519"
    error_message = "Operator-assertion keys are Ed25519."
  }
  assert {
    condition     = jsondecode(aws_kms_key.signing["td-tenant-a-prod"].policy).Statement[1].Principal.AWS[0] == var.trust_signer_role_arn
    error_message = "Only the trust signer can sign trust documents."
  }
  assert {
    condition     = jsondecode(aws_kms_key.signing["oa-tenant-a-prod"].policy).Statement[1].Principal.AWS[0] == var.factory_signer_role_arn
    error_message = "Only the Factory can sign operator assertions."
  }
  assert {
    condition     = aws_kms_key.signing["td-tenant-a-prod"].tags["panasa:tenant"] == "tenant-a" && aws_kms_key.signing["td-tenant-a-prod"].tags["panasa:environment"] == "production"
    error_message = "Keys carry their tenant and environment binding."
  }
}

run "ed25519_approval_key_is_refused" {
  command = plan
  variables {
    signing_keys = {
      "chk-ed" = { purpose = "revocation_checkpoint", tenant_id = "tenant-a", environment = "production", algorithm = "ED25519" }
    }
  }
  expect_failures = [aws_kms_key.signing]
}

run "ecdsa_operator_assertion_key_is_refused" {
  command = plan
  variables {
    signing_keys = {
      "oa-ec" = { purpose = "operator_assertion", tenant_id = "tenant-a", environment = "production", algorithm = "ECDSA_P256_SHA256" }
    }
  }
  expect_failures = [aws_kms_key.signing]
}

run "an_ssm_writer_cannot_be_the_trust_signer" {
  command = plan
  variables {
    trust_signer_role_arn = "arn:aws:iam::111122223333:role/panasa-acme-trust-publisher"
  }
  expect_failures = [aws_kms_key.signing]
}

run "the_factory_cannot_be_the_approval_signer" {
  command = plan
  variables {
    approval_signer_role_arn = "arn:aws:iam::111122223333:role/panasa-factory-task"
  }
  expect_failures = [aws_kms_key.signing]
}

run "a_signer_cannot_administer_its_key" {
  command = plan
  variables {
    key_admin_role_arns = ["arn:aws:iam::111122223333:role/customer-trust-signer"]
  }
  expect_failures = [aws_kms_key.signing]
}
