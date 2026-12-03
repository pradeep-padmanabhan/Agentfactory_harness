# AWS-0132 assessment (B2, AR-20261203-RELEASE-SECURITY-02): per-tenant KMS enforcement.
# MOCKED provider; nothing is applied. Unlike artifact_store.tftest.hcl, every tenant key gets a
# DISTINCT ARN here, so a policy that confused two tenants' keys would fail these assertions.
# Request-level positive/negative evaluation of the same rendered policies:
# docs/architecture/evidence/d16f/b1b4_remediation/b2/aws0132/.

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
  mock_data "aws_partition" {
    defaults = {
      partition = "aws"
    }
  }
}

override_resource {
  target = aws_kms_key.tenant["synthetic-a"]
  values = {
    arn    = "arn:aws:kms:eu-west-2:111111111111:key/aaaaaaaa-0000-0000-0000-00000000000a"
    key_id = "aaaaaaaa-0000-0000-0000-00000000000a"
  }
}

override_resource {
  target = aws_kms_key.tenant["synthetic-b"]
  values = {
    arn    = "arn:aws:kms:eu-west-2:111111111111:key/bbbbbbbb-0000-0000-0000-00000000000b"
    key_id = "bbbbbbbb-0000-0000-0000-00000000000b"
  }
}

variables {
  environment              = "nonprod"
  tenants                  = ["synthetic-a", "synthetic-b"]
  publisher_role_name      = "panasa-nonprod-control-plane-task"
  runtime_role_name_prefix = "panasa-nonprod-rt-tenant-"
  key_admin_role_arns      = ["arn:aws:iam::111111111111:role/panasa-key-admin"]
  break_glass_role_arn     = "arn:aws:iam::111111111111:role/panasa-break-glass"
  s3_gateway_endpoint_id   = "vpce-0123456789abcdef0"
}

run "each_tenant_prefix_is_bound_to_exactly_its_own_key" {
  command = apply

  assert {
    condition     = aws_kms_key.tenant["synthetic-a"].arn != aws_kms_key.tenant["synthetic-b"].arn
    error_message = "The test needs distinct tenant key ARNs."
  }
  assert {
    condition = alltrue([
      for t in ["synthetic-a", "synthetic-b"] : length([
        for s in jsondecode(aws_s3_bucket_policy.artifacts.policy).Statement : s
        if s.Effect == "Deny" && s.Action == "s3:PutObject" && try(s.Resource, "") == "arn:aws:s3:::panasa-nonprod-artifacts-111111111111/tenants/${t}/*"
        && try(s.Condition.StringNotEquals["s3:x-amz-server-side-encryption-aws-kms-key-id"], "") == aws_kms_key.tenant[t].arn
      ]) == 1
    ])
    error_message = "Every tenant prefix must deny any PUT not encrypted with that tenant's own key."
  }
  assert {
    # no statement ever names a key for the wrong tenant's prefix
    condition = alltrue([
      for s in jsondecode(aws_s3_bucket_policy.artifacts.policy).Statement :
      try(s.Condition.StringNotEquals["s3:x-amz-server-side-encryption-aws-kms-key-id"], null) == null
      || s.Resource == "arn:aws:s3:::panasa-nonprod-artifacts-111111111111/tenants/${
        s.Condition.StringNotEquals["s3:x-amz-server-side-encryption-aws-kms-key-id"] == aws_kms_key.tenant["synthetic-a"].arn ? "synthetic-a" : "synthetic-b"
      }/*"
    ])
    error_message = "A tenant prefix is bound to another tenant's key."
  }
  assert {
    # writes outside the tenant prefixes (where only the bucket default would apply) are refused
    condition = one([
      for s in jsondecode(aws_s3_bucket_policy.artifacts.policy).Statement : s.NotResource
      if s.Sid == "WritesOnlyUnderTenantPrefixes"
    ]) == ["arn:aws:s3:::panasa-nonprod-artifacts-111111111111/tenants/synthetic-a/*", "arn:aws:s3:::panasa-nonprod-artifacts-111111111111/tenants/synthetic-b/*"]
    error_message = "PUTs outside the tenant prefixes must be denied."
  }
}

run "tenant_keys_are_usable_only_with_their_own_tenant_context_and_principals" {
  command = apply

  assert {
    condition = alltrue(flatten([
      for t in ["synthetic-a", "synthetic-b"] : [
        for s in jsondecode(aws_kms_key.tenant[t].policy).Statement :
        s.Condition.StringEquals["kms:EncryptionContext:panasa-tenant"] == t
        && s.Condition.StringEquals["kms:ViaService"] == "s3.eu-west-2.amazonaws.com"
        && contains([
          "arn:aws:iam::111111111111:role/panasa-nonprod-control-plane-task",
          "arn:aws:iam::111111111111:role/panasa-nonprod-rt-tenant-${t}-task",
        ], s.Condition.ArnEquals["aws:PrincipalArn"])
        if s.Sid != "Administration"
      ]
    ]))
    error_message = "A tenant key grants use outside S3, outside its tenant context or to another tenant's runtime."
  }
  assert {
    # the only principal-wide grant is administration, and it never includes data-key use
    condition = alltrue(flatten([
      for t in ["synthetic-a", "synthetic-b"] : [
        for s in jsondecode(aws_kms_key.tenant[t].policy).Statement :
        length(setintersection(toset(s.Action), toset(["kms:Decrypt", "kms:Encrypt", "kms:GenerateDataKey", "kms:ReEncrypt*", "kms:*"]))) == 0
        if s.Sid == "Administration"
      ]
    ]))
    error_message = "Key administrators must not be able to use the tenant data key."
  }
  assert {
    condition = alltrue([
      for t in ["synthetic-a", "synthetic-b"] :
      jsondecode(output.runtime_task_policy_json[t]).Statement[2].Resource == aws_kms_key.tenant[t].arn
    ])
    error_message = "A runtime task policy names another tenant's key."
  }
}

run "neither_the_factory_nor_a_runtime_can_weaken_encryption_or_policies" {
  command = apply

  assert {
    condition = alltrue([
      for a in ["s3:PutBucketPolicy", "s3:DeleteBucketPolicy", "s3:PutEncryptionConfiguration", "s3:PutBucketVersioning", "s3:PutBucketObjectLockConfiguration"] :
      contains(one([for s in jsondecode(aws_s3_bucket_policy.artifacts.policy).Statement : s.Action if s.Sid == "ProtectRetention"]), a)
    ])
    error_message = "Policy, encryption and lock changes must be denied to everyone but break-glass."
  }
  assert {
    condition = one([
      for s in jsondecode(aws_s3_bucket_policy.artifacts.policy).Statement : s.Condition.ArnNotEquals["aws:PrincipalArn"]
      if s.Sid == "ProtectRetention"
    ]) == "arn:aws:iam::111111111111:role/panasa-break-glass"
    error_message = "Only the break-glass role is exempt."
  }
  assert {
    condition = alltrue([
      for p in concat([output.publisher_task_policy_json], values(output.runtime_task_policy_json)) :
      length([
        for s in jsondecode(p).Statement : s
        if s.Effect == "Allow" && anytrue([
          for a in flatten([s.Action]) : can(regex("^(iam:|kms:(Put|Create|Update|Schedule|Disable|Enable|Revoke)|s3:(PutBucket|DeleteBucket|PutEncryption))", a))
        ])
      ]) == 0
    ])
    error_message = "A task policy allows changing IAM, a key policy or the bucket configuration."
  }
}
