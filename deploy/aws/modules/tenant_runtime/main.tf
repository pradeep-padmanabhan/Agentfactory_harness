# One TENANT's shared Harness runtime (D16F F2, D16F-C1, AR-1118-16). Created once at tenant
# onboarding and never per agent: agent versions are published INTO this service by the
# Factory's deployment step (versioned, integrity-checked definitions; the runtime verifies
# and activates each one itself). Deploying an agent creates no ECS service, task
# definition, container, role or log group.
#
# Supersedes modules/agent_runtime (one service per agent version) for Panasa
# NON-PRODUCTION ONLY. That module stays documented and is not deleted; the customer-hosted
# (enterprise) topology is not changed by this decision.
#
# Tenant boundary: this service runs as its own task role with this tenant's own database
# login (row-level security unchanged) and this tenant's own control credential, delivered
# to tmpfs by the start-up step (D16F-C2). It never receives another tenant's credential.
# It reads the shared network and platform identifiers; it creates no VPC, subnet,
# endpoint, security group, database, cluster or repository.

terraform {
  required_version = ">= 1.6"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 6.0"
    }
  }
}

variable "environment" {
  type = string
}

variable "tenant_id" {
  type = string
  validation {
    condition     = can(regex("^[a-z0-9][a-z0-9-]{1,28}$", var.tenant_id))
    error_message = "tenant_id must be 2-29 lowercase letters, digits or dashes."
  }
}

variable "runtime_image_digest" {
  description = "sha256:<64 hex> of the approved runtime image (the repository comes from the platform)"
  type        = string
  validation {
    condition     = can(regex("^sha256:[0-9a-f]{64}$", var.runtime_image_digest))
    error_message = "runtime_image_digest must be sha256:<64 hex>."
  }
}

variable "environment_variables" {
  description = "Non-secret, TENANT-level runtime configuration. Never an agent identity or pin."
  type        = map(string)
  default     = {}
  validation {
    condition = alltrue([
      for k, _ in var.environment_variables : !contains([
        "AGENT_ID", "AGENT_DEFINITION_VERSION", "AGENT_DEFINITION_HASH", "PANASA_AGENT_ID",
        "PANASA_AGENT_PIN", "PANASA_LOCAL_DATA_DIR", "PANASA_DELEGATION_TRUST_FILES",
        "PANASA_APPROVED_ORCHESTRATORS", "PANASA_SPECIALIST_ENDPOINTS", "TENANT_ID",
        "PANASA_TENANT_ID", "PANASA_RUNTIME_MODE", "PANASA_TENANT_DELIVERY",
        "PANASA_ARTIFACT_STORE", "PANASA_ARTIFACT_STORE_DIR", "PANASA_ARTIFACT_BUCKET",
        "PANASA_ARTIFACT_BUCKET_OWNER", "PANASA_ARTIFACT_KMS_KEY_ARN",
        "PANASA_TENANT_ACTIVATION", "PANASA_AWS_ACTIVATIONS_TABLE", "PANASA_TRUST_ANCHORS_FILE",
        "PANASA_TRUST_ANCHORS_SHA256",
        # D16F F7 (AR-1124-5): revocation settings, and the variables ECS injects (they are
        # signed-mode triggers; the configuration may not blank or fake them)
        "PANASA_TRUST_REVOCATIONS_ARN", "PANASA_TRUST_REVOCATION_POLL_SECONDS",
        "PANASA_TRUST_REVOCATION_MAX_STALE_SECONDS", "PANASA_TRUST_REVOCATION_MIN_SEQUENCE",
        # D16F F7.1 (F71-D1/D3): the revocation ledger and the document validity bound
        "PANASA_TRUST_LEDGER_BUCKET", "PANASA_TRUST_LEDGER_BUCKET_OWNER",
        "PANASA_TRUST_REVOCATION_MAX_VALIDITY_SECONDS",
        "PANASA_ALLOW_PIN_ONLY", "AWS_EXECUTION_ENV", "ECS_CONTAINER_METADATA_URI",
        "ECS_CONTAINER_METADATA_URI_V4", "AWS_CONTAINER_CREDENTIALS_RELATIVE_URI",
        "AWS_CONTAINER_CREDENTIALS_FULL_URI",
      ], k)
    ])
    error_message = "A tenant runtime is never pinned to an agent, and its tenant, mode, delivery and activation are set by this module only."
  }
}

variable "limits" {
  description = <<-EOT
    Per-tenant resource limits: active agents, in-flight requests per tenant and per agent, and
    the tenant's PostgreSQL connection budget (D16F-F2-R5: one pool for every agent of the
    tenant; a caller waits at most db_acquire_timeout_seconds for a connection, then gets 503).
  EOT
  type = object({
    max_agents                 = optional(number, 32)
    max_inflight               = optional(number, 64)
    max_agent_inflight         = optional(number, 16)
    db_max_connections         = optional(number, 10)
    db_acquire_timeout_seconds = optional(number, 5)
  })
  default = {}
  validation {
    condition = (
      var.limits.max_agents >= 1 && var.limits.max_agents <= 256 &&
      var.limits.max_inflight >= 1 && var.limits.max_inflight <= 1024 &&
      var.limits.max_agent_inflight >= 1 && var.limits.max_agent_inflight <= 256 &&
      var.limits.db_max_connections >= 1 && var.limits.db_max_connections <= 100 &&
      floor(var.limits.db_max_connections) == var.limits.db_max_connections &&
      var.limits.db_acquire_timeout_seconds > 0 && var.limits.db_acquire_timeout_seconds <= 60
    )
    error_message = "Limits are within max_agents 1-256, max_inflight 1-1024, max_agent_inflight 1-256, db_max_connections 1-100 (whole), db_acquire_timeout_seconds (0, 60]."
  }
}

variable "artifact_delivery" {
  description = <<-EOT
    D16F-R3 (AR-1120-2, AR-1123-1): "control" (default; F2 control channel) or "reconcile" (this
    runtime pulls its tenant's published artifacts from the artifact bucket with read-only
    access to its own prefix and key). The runtime supports S3 retrieval since F5 (AR-1123-7,
    local and emulator evidence only); keep "control" in every real environment until the
    separately gated real-AWS validation.
  EOT
  type        = string
  default     = "control"
  validation {
    condition     = contains(["control", "reconcile"], var.artifact_delivery)
    error_message = "artifact_delivery must be control or reconcile."
  }
}

variable "activation_anchor_sha256" {
  description = <<-EOT
    D16F F6 (AR-1124-1, F6-D1): SHA-256 (64 lowercase hex) of the exact activation trust-anchor
    document the deployer approved for this tenant. The runtime refuses to start unless the
    document delivered from the customer's secret matches it, so changing trust needs both the
    customer's trust publisher (the document) and the deployer (this pin).
  EOT
  type        = string
  validation {
    condition     = can(regex("^[0-9a-f]{64}$", var.activation_anchor_sha256))
    error_message = "activation_anchor_sha256 must be 64 lowercase hex characters."
  }
}

variable "revocation" {
  description = <<-EOT
    D16F F7-D3 (AR-1124-5), F7.1 (AR-1124-9, F71-D1/D1b/D3): runtime revocation of customer
    signing keys and activations. The runtime reads ONLY its tenant's prefix of the customer's
    revocation ledger (modules/revocation_ledger) every poll_seconds and refuses every run once
    no successful read has happened for max_stale_seconds (connectivity freshness) or the newest
    valid document has expired; max_validity_seconds bounds a document's validity (default 24 h,
    1 h - 7 d; re-reading never extends it). Approved limits: poll 30-900 s, stale 120-3600 s
    and at least two polls. min_sequence is the deployer-pinned floor (defence in depth; it also
    binds old images after the F71-D1b cut-over). The F7 secret channel is retired.
  EOT
  type = object({
    poll_seconds         = optional(number, 60)
    max_stale_seconds    = optional(number, 900)
    min_sequence         = optional(number, 0)
    max_validity_seconds = optional(number, 86400)
  })
  default = {}
  validation {
    condition = (
      var.revocation.poll_seconds >= 30 && var.revocation.poll_seconds <= 900 &&
      var.revocation.max_stale_seconds >= 120 && var.revocation.max_stale_seconds <= 3600 &&
      var.revocation.max_stale_seconds >= 2 * var.revocation.poll_seconds &&
      var.revocation.min_sequence >= 0 && floor(var.revocation.min_sequence) == var.revocation.min_sequence &&
      var.revocation.max_validity_seconds >= 3600 && var.revocation.max_validity_seconds <= 604800 &&
      floor(var.revocation.max_validity_seconds) == var.revocation.max_validity_seconds
    )
    error_message = "Revocation settings are outside the approved limits (poll 30-900 s, stale 120-3600 s and >= 2 polls, min_sequence a whole number >= 0, max_validity_seconds 3600-604800 whole)."
  }
}

variable "task_policy_json" {
  description = "This tenant's own permissions only (its signing key, its tool secrets, its model ARNs)"
  type        = string
  default     = null
}

variable "orchestrator_test_window" {
  description = "H6-NP only (see ecs_service); null by default"
  type        = object({ approval_ref = string })
  default     = null
}

variable "health_check_command" {
  description = "Container health check (exec form) matching the runtime image"
  type        = list(string)
}

variable "cpu" {
  type    = number
  default = 2048
}

variable "memory" {
  type    = number
  default = 4096
}

variable "tags" {
  type    = map(string)
  default = {}
}

module "network" {
  source      = "../network_lookup"
  environment = var.environment
}

locals {
  platform_root = "/panasa/${var.environment}/platform"
  tenant_root   = "/panasa/${var.environment}/tenants/${var.tenant_id}"
  pull          = var.artifact_delivery == "reconcile"
  platform_keys = toset(concat([
    "cluster_arn", "runtime_repository_arn", "runtime_repository_url", "logs_kms_key_arn",
    "secrets_kms_key_arn", "permissions_boundary_arn", "db_endpoint", "activation_table_arn",
    "activation_table_kms_key_arn", "alarm_topic_arn",
    # D16F F7.1 (F71-D1): the customer's revocation ledger (logging account)
    "trust_ledger_bucket", "trust_ledger_bucket_owner", "trust_ledger_kms_key_arn",
  ], local.pull ? ["artifact_bucket"] : []))
  tenant_keys = toset(concat(
    [
      # D16F F7.1 (F71-D1b): the F7 revocation secret is retired (no longer read)
      "runtime_db_secret_arn", "runtime_control_secret_arn", "activation_anchors_secret_arn",
    ],
    local.pull ? ["artifact_kms_key_arn"] : [],
  ))
}

data "aws_region" "current" {}

data "aws_ssm_parameter" "platform" {
  for_each = local.platform_keys
  name     = "${local.platform_root}/${each.value}"
}

data "aws_ssm_parameter" "tenant" {
  for_each = local.tenant_keys
  name     = "${local.tenant_root}/${each.value}"
}

locals {
  p = { for k, v in data.aws_ssm_parameter.platform : k => nonsensitive(v.value) }
  t = { for k, v in data.aws_ssm_parameter.tenant : k => nonsensitive(v.value) }
  # D16F-R3: read-only access to THIS tenant's artifacts and key (mirrors
  # modules/artifact_store runtime_task_policy_json); never write, delete, list or bypass.
  artifact_bucket = try(local.p["artifact_bucket"], "")
  artifact_key    = try(local.t["artifact_kms_key_arn"], "")
  artifact_statements = [for s in [
    {
      # the runtime's start-up preflight (Object Lock, versioning, SSE-KMS): read-only
      Sid      = "ReadArtifactBucketSafetySettings"
      Effect   = "Allow"
      Action   = ["s3:GetBucketObjectLockConfiguration", "s3:GetBucketVersioning", "s3:GetEncryptionConfiguration"]
      Resource = "arn:aws:s3:::${local.artifact_bucket}"
    },
    {
      Sid      = "ReadOwnTenantArtifacts"
      Effect   = "Allow"
      Action   = ["s3:GetObject", "s3:GetObjectVersion"]
      Resource = "arn:aws:s3:::${local.artifact_bucket}/tenants/${var.tenant_id}/*"
    },
    {
      Sid       = "DecryptWithOwnTenantKey"
      Effect    = "Allow"
      Action    = ["kms:Decrypt"]
      Resource  = local.artifact_key
      Condition = { StringEquals = { "kms:EncryptionContext:panasa-tenant" = var.tenant_id } }
    },
  ] : s if local.pull]
  # D16F F6: signed activation is ALWAYS on (no variable turns it off): read-only, strongly
  # consistent GetItem on THIS tenant's partition of the activation table only.
  ledger_bucket        = local.p["trust_ledger_bucket"]
  ledger_key           = local.p["trust_ledger_kms_key_arn"]
  activation_table     = local.p["activation_table_arn"]
  activation_table_key = local.p["activation_table_kms_key_arn"] # "none": the AWS-managed key
  activation_statements = concat(
    [
      {
        Sid       = "ReadOwnTenantActivations"
        Effect    = "Allow"
        Action    = ["dynamodb:GetItem"]
        Resource  = local.activation_table
        Condition = { "ForAllValues:StringLike" = { "dynamodb:LeadingKeys" = ["TENANT#${var.tenant_id}#AGENT#*"] } }
      },
      {
        # D16F F7.1 (F71-D1): list ITS OWN tenant's ledger entries (versions: replacements and
        # delete markers are detected and fail closed)
        Sid       = "ListOwnTenantRevocationLedger"
        Effect    = "Allow"
        Action    = ["s3:ListBucket", "s3:ListBucketVersions"]
        Resource  = "arn:aws:s3:::${local.ledger_bucket}"
        Condition = { StringEquals = { "s3:prefix" = "revocations/${var.tenant_id}/" } }
      },
      {
        Sid      = "ReadOwnTenantRevocationLedger"
        Effect   = "Allow"
        Action   = ["s3:GetObject", "s3:GetObjectVersion"]
        Resource = "arn:aws:s3:::${local.ledger_bucket}/revocations/${var.tenant_id}/*"
      },
      {
        # start-up preflight of the ledger (Object Lock, versioning, SSE-KMS): read-only
        Sid      = "ReadRevocationLedgerSafetySettings"
        Effect   = "Allow"
        Action   = ["s3:GetBucketObjectLockConfiguration", "s3:GetBucketVersioning", "s3:GetEncryptionConfiguration"]
        Resource = "arn:aws:s3:::${local.ledger_bucket}"
      },
      {
        Sid      = "DecryptOwnTenantRevocationLedgerViaS3"
        Effect   = "Allow"
        Action   = ["kms:Decrypt"]
        Resource = local.ledger_key
        Condition = {
          StringEquals = { "kms:ViaService" = "s3.${element(split(":", local.ledger_key), 3)}.amazonaws.com" }
          StringLike   = { "kms:EncryptionContext:aws:s3:arn" = "arn:aws:s3:::${local.ledger_bucket}/revocations/${var.tenant_id}/*" }
        }
      },
    ],
    local.activation_table_key == "none" ? [] : [{
      # F7-D1: a customer-managed activation-table key, usable only through DynamoDB
      Sid       = "DecryptActivationTableThroughDynamoDb"
      Effect    = "Allow"
      Action    = ["kms:Decrypt"]
      Resource  = local.activation_table_key
      Condition = { StringEquals = { "kms:ViaService" = "dynamodb.${data.aws_region.current.region}.amazonaws.com" } }
    }],
  )
  task_policy = jsonencode({
    Version = "2012-10-17"
    Statement = concat(
      var.task_policy_json == null ? [] : jsondecode(var.task_policy_json).Statement,
      local.artifact_statements,
      local.activation_statements,
    )
  })
  activation_env = {
    PANASA_TENANT_ACTIVATION     = "signed"
    PANASA_AWS_ACTIVATIONS_TABLE = element(split("/", local.activation_table), 1)
    PANASA_TRUST_ANCHORS_FILE    = "/dev/shm/panasa-secrets/activation_anchors"
    PANASA_TRUST_ANCHORS_SHA256  = var.activation_anchor_sha256
    # D16F F7-D3 / F7.1 (F71-D1, D1b, D3): runtime revocation from the ledger ONLY (mandatory
    # in signed mode; the F7 secret channel PANASA_TRUST_REVOCATIONS_ARN is retired)
    PANASA_TRUST_LEDGER_BUCKET                   = local.ledger_bucket
    PANASA_TRUST_LEDGER_BUCKET_OWNER             = local.p["trust_ledger_bucket_owner"]
    PANASA_TRUST_REVOCATION_MAX_VALIDITY_SECONDS = tostring(var.revocation.max_validity_seconds)
    PANASA_TRUST_REVOCATION_POLL_SECONDS         = tostring(var.revocation.poll_seconds)
    PANASA_TRUST_REVOCATION_MAX_STALE_SECONDS    = tostring(var.revocation.max_stale_seconds)
    PANASA_TRUST_REVOCATION_MIN_SEQUENCE         = tostring(var.revocation.min_sequence)
  }
  artifact_env = { for k, v in {
    PANASA_TENANT_DELIVERY       = "reconcile"
    PANASA_ARTIFACT_STORE        = "s3"
    PANASA_ARTIFACT_BUCKET       = local.artifact_bucket
    PANASA_ARTIFACT_BUCKET_OWNER = try(element(split(":", local.artifact_key), 4), "")
    PANASA_ARTIFACT_KMS_KEY_ARN  = local.artifact_key
  } : k => v if local.pull }
}

module "service" {
  source                   = "../ecs_service"
  environment              = var.environment
  name                     = "rt-tenant-${var.tenant_id}"
  image                    = "${local.p["runtime_repository_url"]}@${var.runtime_image_digest}"
  ecr_repository_arn       = local.p["runtime_repository_arn"]
  cluster_arn              = local.p["cluster_arn"]
  cpu                      = var.cpu
  memory                   = var.memory
  subnet_ids               = module.network.app_subnet_ids
  security_group_ids       = [module.network.workloads_security_group_id]
  service_namespace_id     = module.network.service_namespace_id
  permissions_boundary_arn = local.p["permissions_boundary_arn"]
  logs_kms_key_arn         = local.p["logs_kms_key_arn"]
  secrets_kms_key_arn      = local.p["secrets_kms_key_arn"]
  task_policy_json         = local.task_policy
  orchestrator_test_window = var.orchestrator_test_window
  health_check_command     = var.health_check_command
  environment_variables = merge(var.environment_variables, local.artifact_env, local.activation_env, {
    RUNTIME_ENVIRONMENT                      = "test"
    PANASA_RUNTIME_MODE                      = "tenant-host"
    TENANT_ID                                = var.tenant_id
    PANASA_TENANT_RUNTIME_ROOT               = "/var/lib/panasa/tenant"
    PANASA_TENANT_MAX_AGENTS                 = tostring(var.limits.max_agents)
    PANASA_TENANT_MAX_INFLIGHT               = tostring(var.limits.max_inflight)
    PANASA_TENANT_MAX_AGENT_INFLIGHT         = tostring(var.limits.max_agent_inflight)
    PANASA_TENANT_DB_MAX_CONNECTIONS         = tostring(var.limits.db_max_connections)
    PANASA_TENANT_DB_ACQUIRE_TIMEOUT_SECONDS = tostring(var.limits.db_acquire_timeout_seconds)
    PANASA_DB_HOST                           = local.p["db_endpoint"]
    PANASA_DB_SSLMODE                        = "verify-full"
    PANASA_DB_PASSWORD_FILE                  = "/dev/shm/panasa-secrets/db_password"
    PANASA_TENANT_CONTROL_TOKEN_FILE         = "/dev/shm/panasa-secrets/control_token"
  })
  secret_files = { # D16F-C2: THIS tenant's own credentials only
    db_password   = { arn = local.t["runtime_db_secret_arn"] }
    control_token = { arn = local.t["runtime_control_secret_arn"] }
    # D16F F6: the customer's PUBLIC activation trust anchors (digest pinned above)
    activation_anchors = { arn = local.t["activation_anchors_secret_arn"] }
  }
  tags = merge(var.tags, { "panasa:tenant" = var.tenant_id, "panasa:runtime" = "shared-tenant" })
}

# --- D16F F7-D2 L4: detective alarms on the runtime's own start-up and revocation lines ------

resource "aws_cloudwatch_log_metric_filter" "unsigned_start" {
  name           = "panasa-${var.environment}-rt-tenant-${var.tenant_id}-unsigned-start"
  log_group_name = module.service.log_group_name
  pattern        = "{ ($.event = \"tenant_host.activation_mode\") && ($.mode != \"signed\") }"
  metric_transformation {
    name      = "UnsignedStart"
    namespace = "Panasa/TenantRuntime"
    value     = "1"
    unit      = "Count"
  }
}

resource "aws_cloudwatch_metric_alarm" "unsigned_start" {
  alarm_name          = "panasa-${var.environment}-rt-tenant-${var.tenant_id}-unsigned-start"
  alarm_description   = "A tenant runtime in AWS started without signed activation (must never happen: signed activation is mandatory)"
  namespace           = "Panasa/TenantRuntime"
  metric_name         = "UnsignedStart"
  statistic           = "Sum"
  period              = 60
  evaluation_periods  = 1
  threshold           = 0
  comparison_operator = "GreaterThanThreshold"
  treat_missing_data  = "notBreaching"
  alarm_actions       = [local.p["alarm_topic_arn"]]
}

resource "aws_cloudwatch_log_metric_filter" "revocation_poll_failed" {
  name           = "panasa-${var.environment}-rt-tenant-${var.tenant_id}-revocation-poll-failed"
  log_group_name = module.service.log_group_name
  pattern        = "{ $.event = \"trust.revocation_poll.failed\" }"
  metric_transformation {
    name      = "RevocationPollFailed"
    namespace = "Panasa/TenantRuntime"
    value     = "1"
    unit      = "Count"
  }
}

resource "aws_cloudwatch_metric_alarm" "revocation_poll_failed" {
  alarm_name          = "panasa-${var.environment}-rt-tenant-${var.tenant_id}-revocation-poll-failed"
  alarm_description   = "The runtime cannot read or verify its revocation ledger; it will refuse every run once the stale bound passes"
  namespace           = "Panasa/TenantRuntime"
  metric_name         = "RevocationPollFailed"
  statistic           = "Sum"
  period              = 300
  evaluation_periods  = 1
  threshold           = 2
  comparison_operator = "GreaterThanThreshold"
  treat_missing_data  = "notBreaching"
  alarm_actions       = [local.p["alarm_topic_arn"]]
}

output "service_name" {
  value = module.service.service_name
}

output "task_role_arn" {
  value = module.service.task_role_arn
}

output "environment_names" {
  value = module.service.environment_names
}

output "credential_parameters" {
  description = "The tenant-scoped parameters this service's credentials come from (names only)"
  value       = sort([for k, d in data.aws_ssm_parameter.tenant : d.name])
}

output "task_policy_json" {
  description = "The service's task policy (this tenant's own permissions; activation read always, artifact read in reconcile mode)"
  value       = local.task_policy
}
