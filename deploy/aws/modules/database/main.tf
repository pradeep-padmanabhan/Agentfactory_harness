# Shared PostgreSQL for one environment (D16E W6). PREPARED, NOT APPLIED.
#
# One instance per environment, shared by every agent (tenant isolation is enforced inside
# PostgreSQL by roles and row-level security, D16C_TENANT_ISOLATION.md), never one database
# per agent. Terraform creates the instance, its parameters and EMPTY Secrets Manager
# containers for each database login; it never creates database roles, grants or schema.
# Those come from the reviewed migration tooling (`panasa-db migrate`), run by the DBA's
# migration job with the migration credentials only (K2E2-N2). Migrations 0024 and 0025 stay
# GATED: nothing here activates them.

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

variable "data_subnet_ids" {
  type = list(string)
}

variable "database_security_group_id" {
  type = string
}

variable "engine_version" {
  description = "PostgreSQL 17 minor version (matches the accepted local stack: PG 17 + pgvector 0.8.x)"
  type        = string
  default     = "17.7"
  validation {
    condition     = startswith(var.engine_version, "17.")
    error_message = "Only PostgreSQL 17 is accepted (local stack parity)."
  }
}

variable "instance_class" {
  type    = string
  default = "db.t4g.medium"
}

variable "allocated_storage_gb" {
  type    = number
  default = 50
}

variable "multi_az" {
  type    = bool
  default = false
}

variable "backup_retention_days" {
  type    = number
  default = 7
}

variable "rds_kms_key_arn" {
  type = string
}

variable "secrets_kms_key_arn" {
  type = string
}

variable "database_logins" {
  description = "Database logins whose credentials the DBA stores (values are never set by Terraform)"
  type        = list(string)
  default = [
    "migration",          # DBA-held; migration job only (K2E2-N2)
    "factory",            # control plane
    "runtime",            # agent runtimes (per-tenant roles are provisioned in-database)
    "decision_authority", # Decision Authority
    "record_relay",       # checkpoint relay (C-1)
    "operations",         # read-only evidence-integrity monitor
    "backup",             # read-only backup role (T12)
  ]
}

variable "tags" {
  type    = map(string)
  default = {}
}

locals {
  name = "panasa-${var.environment}"
}

resource "aws_db_subnet_group" "this" {
  name       = "${local.name}-db"
  subnet_ids = var.data_subnet_ids
  tags       = var.tags
}

resource "aws_db_parameter_group" "this" {
  name   = "${local.name}-pg17"
  family = "postgres17"

  parameter {
    name  = "rds.force_ssl"
    value = "1"
  }
  parameter {
    name  = "ssl_min_protocol_version"
    value = "TLSv1.2"
  }
  parameter {
    name  = "password_encryption"
    value = "scram-sha-256"
  }
  # Connection logs are retained for audit correlation (customer acceptance plan §3.1).
  parameter {
    name  = "log_connections"
    value = "1"
  }
  parameter {
    name  = "log_disconnections"
    value = "1"
  }
  parameter {
    name  = "log_statement"
    value = "ddl"
  }
  tags = var.tags
}

resource "aws_db_instance" "this" {
  identifier                          = "${local.name}-postgres"
  engine                              = "postgres"
  engine_version                      = var.engine_version
  instance_class                      = var.instance_class
  allocated_storage                   = var.allocated_storage_gb
  storage_type                        = "gp3"
  storage_encrypted                   = true
  kms_key_id                          = var.rds_kms_key_arn
  db_subnet_group_name                = aws_db_subnet_group.this.name
  vpc_security_group_ids              = [var.database_security_group_id]
  parameter_group_name                = aws_db_parameter_group.this.name
  publicly_accessible                 = false
  multi_az                            = var.multi_az
  username                            = "panasa_master"
  manage_master_user_password         = true # RDS stores it in Secrets Manager; never in state
  master_user_secret_kms_key_id       = var.secrets_kms_key_arn
  iam_database_authentication_enabled = false
  backup_retention_period             = var.backup_retention_days
  copy_tags_to_snapshot               = true
  deletion_protection                 = true
  skip_final_snapshot                 = false
  final_snapshot_identifier           = "${local.name}-postgres-final"
  auto_minor_version_upgrade          = false # minor upgrades go through the reviewed pipeline
  performance_insights_enabled        = true
  performance_insights_kms_key_id     = var.rds_kms_key_arn
  enabled_cloudwatch_logs_exports     = ["postgresql"]
  tags                                = var.tags
}

# Empty credential containers: the DBA (or a rotation job) writes the values. Terraform never
# holds a database password.
resource "aws_secretsmanager_secret" "login" {
  for_each                = toset(var.database_logins)
  name                    = "panasa/${var.environment}/database/${each.value}"
  description             = "PostgreSQL login '${each.value}' (value written by the DBA, never by Terraform)"
  kms_key_id              = var.secrets_kms_key_arn
  recovery_window_in_days = 30
  tags                    = merge(var.tags, { "panasa:database-login" = each.value })
}

output "endpoint" {
  value = aws_db_instance.this.address
}

output "port" {
  value = aws_db_instance.this.port
}

output "instance_arn" {
  value = aws_db_instance.this.arn
}

output "login_secret_arns" {
  value = { for k, s in aws_secretsmanager_secret.login : k => s.arn }
}
