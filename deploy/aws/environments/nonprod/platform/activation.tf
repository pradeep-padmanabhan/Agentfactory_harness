# D16F F6 (AR-1123-9, AR-1124-1): customer-signed activation for the tenant runtimes, which in
# AWS non-production run ONLY in signed mode (the runtime refuses pin-only under ECS or S3
# delivery; modules/tenant_runtime always sets signed).
#
# * The activation table: signed activation records. Written ONLY by the customer's approval
#   system (its own role, holding the customer's KMS signing key, K-1); everyone else is denied
#   every write by the table's resource policy, the Factory and the runtimes included. Tenant
#   runtimes read their own tenant's partition only (modules/tenant_runtime).
# * One trust-anchor document per tenant (the customer's PUBLIC verification keys) in Secrets
#   Manager, delivered to the tenant task by the start-up step (secret_files). Its VALUE is
#   written only by the customer's trust-publisher role, never by Terraform (nothing in state).
#   The resource policy denies every value-changing and policy-changing action to every other
#   principal, the deployer included, so the deployer (who pins the document's SHA-256 in the
#   tenant runtime) and the publisher (who writes the document) must BOTH act to change trust.
#   Changing the secret's own policy or metadata after creation therefore needs break-glass.
#
# Prepared and tested with mocked providers only; nothing applied. Real IAM evaluation of these
# policies is part of the separately gated real-AWS validation.

variable "activation_writer_role_arn" {
  description = "The customer approval system's role (writes signed activation records)"
  type        = string
  validation {
    condition     = can(regex("^arn:aws:iam::[0-9]{12}:role/[A-Za-z0-9+=,.@_/-]+$", var.activation_writer_role_arn))
    error_message = "activation_writer_role_arn must be an IAM role ARN."
  }
}

variable "trust_publisher_role_arn" {
  description = "The customer's trust-publisher role (writes the activation trust-anchor documents)"
  type        = string
  validation {
    condition     = can(regex("^arn:aws:iam::[0-9]{12}:role/[A-Za-z0-9+=,.@_/-]+$", var.trust_publisher_role_arn))
    error_message = "trust_publisher_role_arn must be an IAM role ARN."
  }
}

resource "aws_dynamodb_table" "activations" {
  name                        = "panasa-${var.environment}-activations"
  billing_mode                = "PAY_PER_REQUEST"
  hash_key                    = "PK"
  range_key                   = "SK"
  deletion_protection_enabled = true

  attribute {
    name = "PK"
    type = "S"
  }
  attribute {
    name = "SK"
    type = "S"
  }
  point_in_time_recovery {
    enabled = true
  }
  # Signed records, not secrets: the AWS-managed DynamoDB key (the platform's customer-managed
  # keys are each bound to one other service via kms:ViaService). Open for review.
  server_side_encryption {
    enabled = true
  }
  tags = { "panasa:purpose" = "activation-records" }
}

resource "aws_dynamodb_resource_policy" "activations" {
  resource_arn = aws_dynamodb_table.activations.arn
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid       = "OnlyTheCustomerApprovalSystemWrites"
      Effect    = "Deny"
      Principal = "*"
      Action = [
        "dynamodb:PutItem", "dynamodb:UpdateItem", "dynamodb:DeleteItem",
        "dynamodb:BatchWriteItem", "dynamodb:ConditionCheckItem",
      ]
      Resource  = aws_dynamodb_table.activations.arn
      Condition = { ArnNotEquals = { "aws:PrincipalArn" = [var.activation_writer_role_arn, var.break_glass_role_arn] } }
    }]
  })
}

resource "aws_secretsmanager_secret" "tenant_activation_anchors" {
  for_each                = toset(var.synthetic_tenants)
  name                    = "panasa/${var.environment}/tenants/${each.value}/activation-trust-anchors"
  description             = "Tenant ${each.value}'s activation trust anchors (PUBLIC keys; value written by the customer trust publisher)"
  kms_key_id              = module.keys.key_arns["secrets"]
  recovery_window_in_days = 30
  tags                    = { "panasa:tenant" = each.value, "panasa:purpose" = "activation-trust-anchors" }
}

resource "aws_secretsmanager_secret_policy" "tenant_activation_anchors" {
  for_each   = aws_secretsmanager_secret.tenant_activation_anchors
  secret_arn = each.value.arn
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "OnlyTheCustomerTrustPublisherChangesTheDocument"
        Effect    = "Deny"
        Principal = "*"
        Action = [
          "secretsmanager:PutSecretValue", "secretsmanager:UpdateSecret",
          "secretsmanager:UpdateSecretVersionStage", "secretsmanager:RotateSecret",
          "secretsmanager:CancelRotateSecret",
        ]
        Resource  = "*"
        Condition = { ArnNotEquals = { "aws:PrincipalArn" = [var.trust_publisher_role_arn, var.break_glass_role_arn] } }
      },
      {
        Sid       = "PolicyAndLifecycleOnlyByBreakGlass"
        Effect    = "Deny"
        Principal = "*"
        Action = [
          "secretsmanager:PutResourcePolicy", "secretsmanager:DeleteResourcePolicy",
          "secretsmanager:DeleteSecret", "secretsmanager:RestoreSecret",
        ]
        Resource  = "*"
        Condition = { ArnNotEquals = { "aws:PrincipalArn" = var.break_glass_role_arn } }
      },
    ]
  })
}
