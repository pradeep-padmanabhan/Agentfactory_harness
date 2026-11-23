# Non-production artifact bucket (terraform test, MOCKED provider; nothing is applied to AWS).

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
  mock_resource "aws_kms_key" {
    defaults = {
      arn = "arn:aws:kms:eu-west-2:111111111111:key/mock"
    }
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

run "governance_locked_versioned_private_bucket" {
  command = apply # mocked: computed values become known

  assert {
    condition     = aws_s3_bucket.artifacts.object_lock_enabled == true && aws_s3_bucket.artifacts.force_destroy == false
    error_message = "Object Lock on; never force-destroyed."
  }
  assert {
    condition     = aws_s3_bucket.artifacts.bucket == "panasa-nonprod-artifacts-111111111111"
    error_message = "One bucket per environment and account."
  }
  assert {
    condition     = aws_s3_bucket_object_lock_configuration.artifacts.rule[0].default_retention[0].mode == "GOVERNANCE"
    error_message = "GOVERNANCE default retention (D-R3-4); COMPLIANCE needs a separate decision."
  }
  assert {
    condition     = aws_s3_bucket_object_lock_configuration.artifacts.rule[0].default_retention[0].days == 30
    error_message = "Documented 30-day default artifact retention."
  }
  assert {
    condition     = aws_s3_bucket_versioning.artifacts.versioning_configuration[0].status == "Enabled"
    error_message = "Versioning is required for Object Lock."
  }
  assert {
    condition = alltrue([
      aws_s3_bucket_public_access_block.artifacts.block_public_acls,
      aws_s3_bucket_public_access_block.artifacts.block_public_policy,
      aws_s3_bucket_public_access_block.artifacts.ignore_public_acls,
      aws_s3_bucket_public_access_block.artifacts.restrict_public_buckets,
    ])
    error_message = "All public access blocked."
  }
  assert {
    condition     = aws_s3_bucket_ownership_controls.artifacts.rule[0].object_ownership == "BucketOwnerEnforced"
    error_message = "Bucket-owner-enforced ownership (no ACLs)."
  }
}

run "one_key_per_tenant_used_only_via_s3_with_that_tenants_context" {
  command = apply

  assert {
    condition     = length(aws_kms_key.tenant) == 2 && alltrue([for k in aws_kms_key.tenant : k.enable_key_rotation])
    error_message = "One rotating key per tenant (D-R3-3)."
  }
  assert {
    condition = alltrue([
      for t, k in aws_kms_key.tenant : alltrue([
        for s in jsondecode(k.policy).Statement : s.Condition["StringEquals"]["kms:EncryptionContext:panasa-tenant"] == t
        if s.Sid != "Administration"
      ])
    ])
    error_message = "Each key is usable only with its own tenant's encryption context."
  }
  assert {
    condition = alltrue([
      for t, k in aws_kms_key.tenant : contains(
        [for s in jsondecode(k.policy).Statement : try(s.Condition["ArnEquals"]["aws:PrincipalArn"], "")],
        "arn:aws:iam::111111111111:role/panasa-nonprod-rt-tenant-${t}-task"
      )
    ])
    error_message = "Only that tenant's runtime role may decrypt (matched by name)."
  }
  assert {
    condition = alltrue([
      for k in aws_kms_key.tenant : alltrue([
        for s in jsondecode(k.policy).Statement : s.Condition["StringEquals"]["kms:ViaService"] == "s3.eu-west-2.amazonaws.com"
        if s.Sid != "Administration"
      ])
    ])
    error_message = "Keys are used only through S3."
  }
}

run "bucket_policy_enforces_tls_prefixes_write_once_endpoint_and_retention" {
  command = apply

  assert {
    condition = length(setsubtract(
      ["TlsOnly", "WritesOnlyUnderTenantPrefixes", "WriteOnce", "PublisherAndRuntimesOnlyThroughTheEndpoint", "ProtectRetention", "TenantKeyOnlySyntheticA", "TenantKeyOnlySyntheticB"],
      [for s in jsondecode(aws_s3_bucket_policy.artifacts.policy).Statement : s.Sid]
    )) == 0
    error_message = "Every protective statement is present."
  }
  assert {
    condition = one([
      for s in jsondecode(aws_s3_bucket_policy.artifacts.policy).Statement : s.Condition["ArnNotEquals"]["aws:PrincipalArn"]
      if s.Sid == "ProtectRetention"
    ]) == "arn:aws:iam::111111111111:role/panasa-break-glass"
    error_message = "Only break-glass may weaken retention controls."
  }
  assert {
    condition = contains(one([
      for s in jsondecode(aws_s3_bucket_policy.artifacts.policy).Statement : s.Action
      if s.Sid == "ProtectRetention"
    ]), "s3:BypassGovernanceRetention")
    error_message = "Governance bypass is denied to everyone else."
  }
}

run "task_policies_are_least_privilege" {
  command = apply

  assert {
    condition = alltrue([
      for t, doc in output.runtime_task_policy_json : alltrue([
        for s in jsondecode(doc).Statement : s.Effect == "Deny" || s.Resource == "arn:aws:s3:::panasa-nonprod-artifacts-111111111111/tenants/${t}/*" || startswith(s.Resource, "arn:aws:kms:") || (
          # D16F F5: preflight's read of THIS bucket's lock, versioning and encryption settings
          s.Sid == "ReadBucketSafetySettings" && s.Resource == "arn:aws:s3:::panasa-nonprod-artifacts-111111111111" &&
          toset(s.Action) == toset(["s3:GetBucketObjectLockConfiguration", "s3:GetBucketVersioning", "s3:GetEncryptionConfiguration"])
        )
      ])
    ])
    error_message = "A runtime reads only its own tenant prefix (plus the bucket's safety settings)."
  }
  assert {
    condition = alltrue([
      for doc in values(output.runtime_task_policy_json) : length(setintersection(
        toset(flatten([for s in jsondecode(doc).Statement : s.Action if s.Effect == "Allow"])),
        toset(["s3:PutObject", "s3:DeleteObject", "s3:ListBucket", "s3:BypassGovernanceRetention"])
      )) == 0
    ])
    error_message = "A runtime can never write, delete, list or bypass retention."
  }
  assert {
    condition = contains(
      flatten([for s in jsondecode(output.publisher_task_policy_json).Statement : s.Action if s.Effect == "Deny"]),
      "s3:BypassGovernanceRetention"
    )
    error_message = "The publisher can never bypass governance retention."
  }
  assert {
    condition = alltrue([
      for s in jsondecode(output.publisher_task_policy_json).Statement :
      !contains(flatten([s.Action]), "s3:GetObject") || !can(s.Condition.StringEquals["s3:x-amz-server-side-encryption"])
    ])
    error_message = "An upload-only condition key never guards the publisher's GET (it would never match)."
  }
  assert {
    condition = alltrue([
      for doc in concat([output.publisher_task_policy_json], values(output.runtime_task_policy_json)) :
      length([for s in jsondecode(doc).Statement : s if s.Sid == "ReadBucketSafetySettings"]) == 1
    ])
    error_message = "Publisher and runtimes can read the bucket settings their preflight checks."
  }
}

run "unsafe_inputs_are_refused" {
  command = plan
  variables {
    tenants        = ["../escape"]
    retention_days = 0
  }
  expect_failures = [var.tenants, var.retention_days]
}
