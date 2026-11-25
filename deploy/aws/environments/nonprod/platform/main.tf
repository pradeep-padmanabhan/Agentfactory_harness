# The shared platform for one environment (D16E G1). Applied by the workload apply role after
# the network and security-keys stacks. Creates the things every agent shares (keys, database,
# cluster, image repositories, console ingress, sign-in, alarms) and the two platform services
# (control plane, Decision Authority). Agents are NOT created here. D16F F2 (AR-1118-16):
# each TENANT gets one shared runtime at onboarding (modules/tenant_runtime, see
# ../tenant-runtime); agent versions are published into it and never get their own service.
# The per-agent stack (modules/agent_runtime, ../agent-runtime-example) is SUPERSEDED for
# Panasa non-production and kept, documented, as the alternative topology.
#
# Not yet deployable end to end (recorded in D16E_IMPLEMENTATION_REPORT.md): the services read
# keys/certificates/trust documents from files (F-E2) and the control plane has no AWS
# deployment backend for agent runtimes (F-E3).

module "network" {
  source      = "../../../modules/network_lookup"
  environment = var.environment
}

module "keys" {
  source              = "../../../modules/platform_keys"
  environment         = var.environment
  key_admin_role_arns = var.key_admin_role_arns
}

module "database" {
  source                     = "../../../modules/database"
  environment                = var.environment
  data_subnet_ids            = module.network.data_subnet_ids
  database_security_group_id = module.network.database_security_group_id
  rds_kms_key_arn            = module.keys.key_arns["rds"]
  secrets_kms_key_arn        = module.keys.key_arns["secrets"]
  # D16F F2: one runtime login PER TENANT (row-level security unchanged); a tenant runtime
  # never holds another tenant's credential. The shared "runtime" container stays for the
  # superseded per-agent topology.
  database_logins = concat(
    ["migration", "factory", "runtime", "decision_authority", "record_relay", "operations", "backup"],
    [for t in var.synthetic_tenants : "runtime-${t}"],
  )
}

# D16F F2: each tenant runtime's control credential (Factory -> runtime publication channel).
# The value is written by the operator, never by Terraform (no secret in state).
resource "aws_secretsmanager_secret" "tenant_runtime_control" {
  for_each                = toset(var.synthetic_tenants)
  name                    = "panasa/${var.environment}/tenants/${each.value}/runtime-control"
  description             = "Control credential of tenant ${each.value}'s shared runtime (value written by the operator)"
  kms_key_id              = module.keys.key_arns["secrets"]
  recovery_window_in_days = 30
  tags                    = { "panasa:tenant" = each.value }
}

# Tenant-scoped identifiers each tenant runtime stack reads (modules/tenant_runtime). Non-secret.
resource "aws_ssm_parameter" "tenant" {
  for_each = merge([
    for t in var.synthetic_tenants : {
      "${t}/runtime_db_secret_arn"      = local.db_logins["runtime-${t}"]
      "${t}/runtime_control_secret_arn" = aws_secretsmanager_secret.tenant_runtime_control[t].arn
      "${t}/artifact_kms_key_arn"       = module.artifact_store.tenant_kms_key_arns[t]
      # D16F F6: where the tenant runtime's start-up step reads its activation trust anchors
      "${t}/activation_anchors_secret_arn" = module.activation_trust.anchors_secret_arns[t]
      # D16F F7.1 (F71-D1b): the F7 revocation secret is RETIRED (frozen, read by nothing) and
      # no longer published; the runtimes read the revocation ledger (platform parameters).
    }
  ]...)
  name        = "/panasa/${var.environment}/tenants/${each.key}"
  description = "Owned by the platform stack; read-only for the tenant runtime stack"
  type        = "String"
  value       = each.value
}

module "cluster" {
  source      = "../../../modules/ecs_cluster"
  environment = var.environment
}

module "ecr" {
  source      = "../../../modules/ecr"
  environment = var.environment
  kms_key_arn = module.keys.key_arns["ecr"]
  # D16F F7-D2 L3: only the pipeline (and break-glass) writes images
  push_principal_arns = concat(var.deployment_pipeline_role_arns, [var.break_glass_role_arn])
}

module "ingress" {
  source                      = "../../../modules/ingress"
  environment                 = var.environment
  vpc_id                      = module.network.vpc_id
  subnet_ids                  = var.internet_facing_console ? module.network.ingress_subnet_ids : module.network.app_subnet_ids
  internal                    = !var.internet_facing_console
  allowed_cidrs               = var.console_allowed_cidrs
  certificate_arn             = var.console_certificate_arn
  workloads_security_group_id = module.network.workloads_security_group_id
}

module "cognito" {
  source        = "../../../modules/cognito"
  environment   = var.environment
  callback_urls = ["https://${var.console_hostname}/auth/callback"]
  logout_urls   = ["https://${var.console_hostname}/"]
  domain_prefix = "panasa-${var.environment}-${var.account_id}"
  tenant_scopes = var.synthetic_tenants
}

data "aws_ssm_parameter" "signing_key_arns" {
  name = "/panasa/${var.environment}/security/signing-key-arns"
}

locals {
  signing_key_arns = jsondecode(nonsensitive(data.aws_ssm_parameter.signing_key_arns.value))
  factory_keys     = [for name, arn in local.signing_key_arns : arn if startswith(name, "oa-")]
  public_key_arns  = values(local.signing_key_arns)
  db_logins        = module.database.login_secret_arns
}

module "control_plane" {
  source                   = "../../../modules/ecs_service"
  environment              = var.environment
  name                     = "control-plane"
  image                    = "${module.ecr.repository_urls["factory-control-plane"]}@${var.image_digests["control-plane"]}"
  ecr_repository_arn       = module.ecr.repository_arns["factory-control-plane"]
  cluster_arn              = module.cluster.cluster_arn
  cpu                      = 1024
  memory                   = 2048
  subnet_ids               = module.network.app_subnet_ids
  security_group_ids       = [module.network.workloads_security_group_id]
  service_namespace_id     = module.network.service_namespace_id
  target_group_arn         = module.ingress.target_group_arn
  permissions_boundary_arn = var.permissions_boundary_arn
  logs_kms_key_arn         = module.keys.key_arns["logs"]
  secrets_kms_key_arn      = module.keys.key_arns["secrets"]
  health_check_command     = var.health_check_commands["control-plane"]
  environment_variables = merge({
    RUNTIME_ENVIRONMENT              = "test"
    PANASA_FACTORY_AUTH              = "cognito"
    PANASA_FACTORY_ACCOUNT_DIRECTORY = "postgres" # D16F-C3/C4 (gated migration 0026)
    PANASA_FACTORY_IDP_SIGN_OUT      = "cognito"  # D16F-C4, AR-1118-15
    PANASA_COGNITO_REGION            = var.region
    PANASA_COGNITO_USER_POOL_ID      = module.cognito.user_pool_id
    PANASA_COGNITO_APP_CLIENT_IDS    = module.cognito.console_client_id
    PANASA_COGNITO_REQUIRE_POOL_MFA  = "true"
    PANASA_FACTORY_ENVIRONMENT_SCOPE = var.environment
    PANASA_FACTORY_CORS_ORIGINS      = "https://${var.console_hostname}"
    PANASA_DB_HOST                   = module.database.endpoint
    PANASA_DB_PORT                   = tostring(module.database.port)
    PANASA_DB_SSLMODE                = "verify-full"
    PANASA_DB_PASSWORD_FILE          = "/dev/shm/panasa-secrets/db_password"
    PANASA_FACTORY_RUNTIME_TOPOLOGY  = "per-tenant" # D16F F2, AR-1118-16
    }, var.artifact_delivery == "artifact-store" ? {
    # D16F-R3-R1 (AR-1123-1): publish to the artifact bucket with each tenant's own key.
    # Enable only after F5 wires the tenant runtimes' S3 retrieval (they refuse it until then).
    PANASA_FACTORY_ARTIFACT_DELIVERY     = "artifact-store"
    PANASA_FACTORY_ARTIFACT_STORE        = "s3"
    PANASA_FACTORY_ARTIFACT_BUCKET       = module.artifact_store.bucket_name
    PANASA_FACTORY_ARTIFACT_BUCKET_OWNER = var.account_id
    PANASA_FACTORY_ARTIFACT_REGION       = var.region
    PANASA_FACTORY_ARTIFACT_KMS_KEYS     = jsonencode(module.artifact_store.tenant_kms_key_arns)
  } : {})
  secret_files = merge( # D16F-C2: delivered to tmpfs by the start-up step, never env-injected
    { db_password = { arn = local.db_logins["factory"] } },
    # D16F F2: the publication channel to each tenant's shared runtime
    { for t in var.synthetic_tenants : "tenant-${t}-runtime-control" => { arn = aws_secretsmanager_secret.tenant_runtime_control[t].arn } },
  )
  task_policy_json = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid      = "SignOperatorAssertions"
        Effect   = "Allow"
        Action   = ["kms:Sign", "kms:GetPublicKey", "kms:DescribeKey"]
        Resource = length(local.factory_keys) > 0 ? local.factory_keys : ["arn:aws:kms:${var.region}:${var.account_id}:key/none"]
      },
      {
        # D16F-C4: global sign-out of a suspended/revoked account, on this pool only
        Sid      = "GlobalSignOutOnOwnPool"
        Effect   = "Allow"
        Action   = ["cognito-idp:AdminUserGlobalSignOut"]
        Resource = module.cognito.user_pool_arn
      },
    ]
  })
}

module "decision_authority" {
  source                   = "../../../modules/ecs_service"
  environment              = var.environment
  name                     = "decision-authority"
  image                    = "${module.ecr.repository_urls["decision-authority"]}@${var.image_digests["decision-authority"]}"
  ecr_repository_arn       = module.ecr.repository_arns["decision-authority"]
  cluster_arn              = module.cluster.cluster_arn
  container_port           = 8443
  subnet_ids               = module.network.app_subnet_ids
  security_group_ids       = [module.network.workloads_security_group_id]
  service_namespace_id     = module.network.service_namespace_id
  permissions_boundary_arn = var.permissions_boundary_arn
  logs_kms_key_arn         = module.keys.key_arns["logs"]
  secrets_kms_key_arn      = module.keys.key_arns["secrets"]
  health_check_command     = var.health_check_commands["decision-authority"]
  environment_variables = {
    RUNTIME_ENVIRONMENT     = "test"
    PANASA_DA_HOST          = "0.0.0.0"
    PANASA_DA_PORT          = "8443"
    PANASA_DB_HOST          = module.database.endpoint
    PANASA_DB_PORT          = tostring(module.database.port)
    PANASA_DB_SSLMODE       = "verify-full"
    PANASA_DB_PASSWORD_FILE = "/dev/shm/panasa-secrets/db_password"
  }
  secret_files = { # D16F-C2
    db_password = { arn = local.db_logins["decision_authority"] }
  }
  task_policy_json = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid      = "VerifyWithPublicKeys"
      Effect   = "Allow"
      Action   = ["kms:GetPublicKey", "kms:DescribeKey"]
      Resource = length(local.public_key_arns) > 0 ? local.public_key_arns : ["arn:aws:kms:${var.region}:${var.account_id}:key/none"]
    }]
  })
}

# Private ClamAV signature mirror storage (G4). The scanner and acquisition services are not
# defined yet: they need the scanner and acquisition images (W8) and the acquisition egress
# subnet (AWS prerequisites in D16E_IMPLEMENTATION_REPORT.md).
module "clamav_mirror" {
  source                 = "../../../modules/clamav_mirror"
  environment            = var.environment
  key_admin_role_arns    = var.key_admin_role_arns
  break_glass_role_arn   = var.break_glass_role_arn
  s3_gateway_endpoint_id = module.network.s3_endpoint_id
  acquisition_role_arn   = "arn:aws:iam::${var.account_id}:role/panasa-${var.environment}-clamav-acquisition-task"
  scanner_role_arn       = "arn:aws:iam::${var.account_id}:role/panasa-${var.environment}-clamav-scanner-task"
}

# D16F-R3 (AR-1120-1/2, AR-1123-1): published agent artifacts, one KMS key per tenant. Role
# names are deterministic, so neither the keys nor the bucket reference the services (no cycle).
module "artifact_store" {
  source                   = "../../../modules/artifact_store"
  environment              = var.environment
  tenants                  = var.synthetic_tenants
  publisher_role_name      = "panasa-${var.environment}-control-plane-task"
  runtime_role_name_prefix = "panasa-${var.environment}-rt-tenant-"
  key_admin_role_arns      = var.key_admin_role_arns
  break_glass_role_arn     = var.break_glass_role_arn
  s3_gateway_endpoint_id   = module.network.s3_endpoint_id
}

# The Factory's publisher permissions (a separate resource: the control plane's own policy
# never references the artifact store, so the graph stays acyclic).
resource "aws_iam_role_policy" "factory_artifact_publisher" {
  name   = "artifact-publisher"
  role   = element(split("/", module.control_plane.task_role_arn), 1)
  policy = module.artifact_store.publisher_task_policy_json
}

module "observability" {
  source                   = "../../../modules/observability"
  environment              = var.environment
  sns_kms_key_arn          = module.keys.key_arns["sns"]
  cluster_name             = module.cluster.cluster_name
  service_names            = [module.control_plane.service_name, module.decision_authority.service_name]
  db_instance_identifier   = "panasa-${var.environment}-postgres"
  load_balancer_arn_suffix = module.ingress.load_balancer_arn_suffix
}

# Identifiers every per-agent stack reads (modules/agent_runtime). Non-secret.
locals {
  platform_parameters = {
    cluster_arn              = module.cluster.cluster_arn
    runtime_repository_arn   = module.ecr.repository_arns["agent-runtime"]
    runtime_repository_url   = module.ecr.repository_urls["agent-runtime"]
    logs_kms_key_arn         = module.keys.key_arns["logs"]
    secrets_kms_key_arn      = module.keys.key_arns["secrets"]
    permissions_boundary_arn = var.permissions_boundary_arn
    runtime_db_secret_arn    = local.db_logins["runtime"]
    db_endpoint              = module.database.endpoint
    alarm_topic_arn          = module.observability.alarm_topic_arn
    artifact_bucket          = module.artifact_store.bucket_name
    activation_table_arn     = module.activation_trust.table_arn # D16F F6
    # D16F F7-D1: "none" = the AWS-managed key (SSM values cannot be empty)
    activation_table_kms_key_arn = coalesce(module.activation_trust.table_kms_key_arn, "none")
    # D16F F7.1 (F71-D1): the customer's revocation ledger (logging account)
    trust_ledger_bucket       = var.trust_ledger_bucket
    trust_ledger_bucket_owner = var.trust_ledger_bucket_owner
    trust_ledger_kms_key_arn  = var.trust_ledger_kms_key_arn
  }
}

resource "aws_ssm_parameter" "platform" {
  for_each    = local.platform_parameters
  name        = "/panasa/${var.environment}/platform/${each.key}"
  description = "Owned by the platform stack; read-only for agent stacks"
  type        = "String"
  value       = each.value
}

output "console_dns_name" {
  value = module.ingress.dns_name
}

output "cognito_issuer" {
  value = module.cognito.issuer
}

output "database_login_secret_arns" {
  value = module.database.login_secret_arns
}
