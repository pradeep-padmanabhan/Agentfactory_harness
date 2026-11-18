# Reusable Fargate service (D16E). Used for the control plane, the Decision Authority, the
# scanner and every per-agent runtime. It consumes the shared network; it never creates VPCs,
# subnets, endpoints or shared security groups.
#
# Security properties enforced here, not left to callers:
# - the image must be referenced by digest (`repo@sha256:<64 hex>`); tags are refused (F11);
# - read-only root filesystem, non-root user, no privilege escalation, no public IP;
# - two roles: an EXECUTION role (pull this service's image, write its own log group) and a
#   TASK role with the caller's policy plus read access to exactly the listed secret files;
# - secrets are never injected as environment variables (D16F-C2): the container's separate
#   start-up step reads the listed ARNs into tmpfs files, then execs the service;
# - ECS Exec is disabled; deployments roll back automatically on failure (R22).

terraform {
  required_version = ">= 1.6"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 6.0"
    }
  }
}

data "aws_region" "current" {}

locals {
  full_name   = "panasa-${var.environment}-${var.name}"
  repo_name   = split("@", var.image)[0]
  secret_arns = distinct([for f in values(var.secret_files) : f.arn])
  secret_manifest = length(var.secret_files) == 0 ? {} : {
    PANASA_SECRET_MANIFEST = jsonencode({
      root = var.secret_root
      files = [for n in sort(keys(var.secret_files)) : merge(
        { name = n, arn = var.secret_files[n].arn },
        var.secret_files[n].json_key == null ? {} : { json_key = var.secret_files[n].json_key },
      )]
    })
  }
  # H6-NP: the orchestrator test switch exists only inside an explicitly approved,
  # non-production test window (D16E §4.2). H-6 refuses orchestrators otherwise.
  window_env = var.orchestrator_test_window == null ? {} : {
    PANASA_ORCHESTRATOR_TEST_ACTIVATION = "enabled-incomplete"
    PANASA_H6NP_APPROVAL_REF            = var.orchestrator_test_window.approval_ref
  }
  container_env = merge(var.environment_variables, local.window_env, local.secret_manifest)
}

resource "aws_cloudwatch_log_group" "this" {
  name              = "/panasa/${var.environment}/${var.name}"
  retention_in_days = var.log_retention_days
  kms_key_id        = var.logs_kms_key_arn
  tags              = var.tags
}

resource "aws_iam_role" "execution" {
  name                 = "${local.full_name}-exec"
  permissions_boundary = var.permissions_boundary_arn
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "ecs-tasks.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })
  tags = var.tags
}

resource "aws_iam_role_policy" "execution" {
  name = "pull-and-logs"
  role = aws_iam_role.execution.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = concat(
      [
        {
          Sid      = "EcrAuth"
          Effect   = "Allow"
          Action   = ["ecr:GetAuthorizationToken"]
          Resource = "*" # GetAuthorizationToken has no resource-level permissions
        },
        {
          Sid      = "PullThisImage"
          Effect   = "Allow"
          Action   = ["ecr:BatchGetImage", "ecr:GetDownloadUrlForLayer", "ecr:BatchCheckLayerAvailability"]
          Resource = var.ecr_repository_arn
        },
        {
          Sid      = "OwnLogGroup"
          Effect   = "Allow"
          Action   = ["logs:CreateLogStream", "logs:PutLogEvents"]
          Resource = "${aws_cloudwatch_log_group.this.arn}:*"
        },
      ],
    )
  })
}

resource "aws_iam_role" "task" {
  name                 = "${local.full_name}-task"
  permissions_boundary = var.permissions_boundary_arn
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "ecs-tasks.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })
  tags = var.tags
}

resource "aws_iam_role_policy" "task" {
  count  = var.task_policy_json == null ? 0 : 1
  name   = "service-permissions"
  role   = aws_iam_role.task.id
  policy = var.task_policy_json
}

# D16F-C2: the TASK role (used by the start-up step inside the container) reads exactly the
# listed secrets; nothing in the execution role can read a secret value.
resource "aws_iam_role_policy" "secret_files" {
  count = length(local.secret_arns) == 0 ? 0 : 1
  name  = "listed-secret-files"
  role  = aws_iam_role.task.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = concat(
      [{
        Sid      = "ListedSecretsOnly"
        Effect   = "Allow"
        Action   = ["secretsmanager:GetSecretValue"]
        Resource = local.secret_arns
      }],
      var.secrets_kms_key_arn == null ? [] : [{
        Sid      = "DecryptListedSecrets"
        Effect   = "Allow"
        Action   = ["kms:Decrypt"]
        Resource = var.secrets_kms_key_arn
        Condition = {
          StringEquals = { "kms:ViaService" = "secretsmanager.${data.aws_region.current.region}.amazonaws.com" }
        }
      }],
    )
  })
}

resource "aws_service_discovery_service" "this" {
  count = var.service_namespace_id == null ? 0 : 1
  name  = var.name
  dns_config {
    namespace_id   = var.service_namespace_id
    routing_policy = "MULTIVALUE"
    dns_records {
      type = "A"
      ttl  = 10
    }
  }
  tags = var.tags
}

resource "aws_ecs_task_definition" "this" {
  family                   = local.full_name
  requires_compatibilities = ["FARGATE"]
  network_mode             = "awsvpc"
  cpu                      = var.cpu
  memory                   = var.memory
  execution_role_arn       = aws_iam_role.execution.arn
  task_role_arn            = aws_iam_role.task.arn

  runtime_platform {
    operating_system_family = "LINUX"
    cpu_architecture        = var.cpu_architecture
  }

  volume {
    name = "tmp"
  }

  container_definitions = jsonencode([{
    name                   = var.name
    image                  = var.image
    essential              = true
    readonlyRootFilesystem = true
    user                   = var.container_user
    stopTimeout            = var.stop_timeout_seconds
    portMappings           = [{ containerPort = var.container_port, protocol = "tcp" }]
    environment            = [for k in sort(keys(local.container_env)) : { name = k, value = local.container_env[k] }]
    mountPoints            = [{ sourceVolume = "tmp", containerPath = "/tmp", readOnly = false }]
    linuxParameters        = { capabilities = { drop = ["ALL"] }, initProcessEnabled = true }
    healthCheck = {
      command     = var.health_check_command
      interval    = 30
      timeout     = 5
      retries     = 3
      startPeriod = 60
    }
    logConfiguration = {
      logDriver = "awslogs"
      options = {
        awslogs-group         = aws_cloudwatch_log_group.this.name
        awslogs-region        = data.aws_region.current.region
        awslogs-stream-prefix = var.name
      }
    }
  }])
  tags = var.tags
}

resource "aws_ecs_service" "this" {
  name                   = local.full_name
  cluster                = var.cluster_arn
  task_definition        = aws_ecs_task_definition.this.arn
  desired_count          = var.desired_count
  launch_type            = "FARGATE"
  enable_execute_command = false
  propagate_tags         = "SERVICE"

  network_configuration {
    subnets          = var.subnet_ids
    security_groups  = var.security_group_ids
    assign_public_ip = false
  }

  deployment_circuit_breaker {
    enable   = true
    rollback = true
  }
  deployment_minimum_healthy_percent = 100 # the previous version keeps serving (R22)
  deployment_maximum_percent         = 200

  dynamic "service_registries" {
    for_each = aws_service_discovery_service.this
    content {
      registry_arn = service_registries.value.arn
    }
  }

  dynamic "load_balancer" {
    for_each = var.target_group_arn == null ? [] : [var.target_group_arn]
    content {
      target_group_arn = load_balancer.value
      container_name   = var.name
      container_port   = var.container_port
    }
  }
  tags = var.tags
}
