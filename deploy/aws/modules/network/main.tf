# Environment-owned shared network (D16E G5). PREPARED, NOT APPLIED.
#
# Created ONCE per environment and never by an agent deployment. It owns the VPC, subnets,
# routing, the shared VPC endpoints, private DNS (endpoint DNS and the service-discovery
# namespace) and the common security groups. Every other stack (platform services and every
# per-agent runtime) READS the identifiers this stack publishes to SSM under
# /panasa/<environment>/network/* and never creates network resources of its own, so two
# agents in one VPC can never create conflicting endpoints (S-10 / G5).
#
# Workloads have NO route to the internet: there is no NAT gateway, private route tables have
# no default route, and the workload security group's egress is limited to the endpoints, the
# S3/DynamoDB gateway prefix lists and the database (R17 / F6). Public subnets exist only when
# an internet-facing load balancer is requested, and carry nothing else.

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

data "aws_availability_zones" "available" {
  state = "available"
}

locals {
  azs        = slice(data.aws_availability_zones.available.names, 0, var.az_count)
  name       = "${var.name_prefix}-${var.environment}"
  param_root = "/panasa/${var.environment}/network"
  region     = data.aws_region.current.region
  # 10.x.0.0/16 -> /20 blocks: app subnets 0..2, data subnets 4..6, public 8..10.
  app_cidrs    = [for i, _ in local.azs : cidrsubnet(var.cidr_block, 4, i)]
  data_cidrs   = [for i, _ in local.azs : cidrsubnet(var.cidr_block, 4, i + 4)]
  public_cidrs = [for i, _ in local.azs : cidrsubnet(var.cidr_block, 4, i + 8)]
  tags         = merge(var.tags, { "panasa:environment" = var.environment, "panasa:owner" = "environment-network" })
}

resource "aws_vpc" "this" {
  cidr_block           = var.cidr_block
  enable_dns_support   = true
  enable_dns_hostnames = true
  tags                 = merge(local.tags, { Name = local.name })
}

# The default security group is emptied: nothing may rely on it.
resource "aws_default_security_group" "this" {
  vpc_id = aws_vpc.this.id
  tags   = merge(local.tags, { Name = "${local.name}-default-unused" })
}

resource "aws_subnet" "app" {
  count             = length(local.azs)
  vpc_id            = aws_vpc.this.id
  cidr_block        = local.app_cidrs[count.index]
  availability_zone = local.azs[count.index]
  tags              = merge(local.tags, { Name = "${local.name}-app-${local.azs[count.index]}", "panasa:tier" = "app" })
}

resource "aws_subnet" "data" {
  count             = length(local.azs)
  vpc_id            = aws_vpc.this.id
  cidr_block        = local.data_cidrs[count.index]
  availability_zone = local.azs[count.index]
  tags              = merge(local.tags, { Name = "${local.name}-data-${local.azs[count.index]}", "panasa:tier" = "data" })
}

resource "aws_subnet" "public" {
  count                   = var.create_public_ingress_subnets ? length(local.azs) : 0
  vpc_id                  = aws_vpc.this.id
  cidr_block              = local.public_cidrs[count.index]
  availability_zone       = local.azs[count.index]
  map_public_ip_on_launch = false
  tags                    = merge(local.tags, { Name = "${local.name}-ingress-${local.azs[count.index]}", "panasa:tier" = "ingress" })
}

# Private route tables: local route only, plus the S3 and DynamoDB gateway endpoints.
resource "aws_route_table" "private" {
  vpc_id = aws_vpc.this.id
  tags   = merge(local.tags, { Name = "${local.name}-private" })
}

resource "aws_route_table_association" "app" {
  count          = length(aws_subnet.app)
  subnet_id      = aws_subnet.app[count.index].id
  route_table_id = aws_route_table.private.id
}

resource "aws_route_table_association" "data" {
  count          = length(aws_subnet.data)
  subnet_id      = aws_subnet.data[count.index].id
  route_table_id = aws_route_table.private.id
}

resource "aws_internet_gateway" "this" {
  count  = var.create_public_ingress_subnets ? 1 : 0
  vpc_id = aws_vpc.this.id
  tags   = merge(local.tags, { Name = "${local.name}-igw" })
}

resource "aws_route_table" "public" {
  count  = var.create_public_ingress_subnets ? 1 : 0
  vpc_id = aws_vpc.this.id
  tags   = merge(local.tags, { Name = "${local.name}-ingress" })
}

resource "aws_route" "public_default" {
  count                  = var.create_public_ingress_subnets ? 1 : 0
  route_table_id         = aws_route_table.public[0].id
  destination_cidr_block = "0.0.0.0/0"
  gateway_id             = aws_internet_gateway.this[0].id
}

resource "aws_route_table_association" "public" {
  count          = length(aws_subnet.public)
  subnet_id      = aws_subnet.public[count.index].id
  route_table_id = aws_route_table.public[0].id
}

# ---------------------------------------------------------------- common security groups

resource "aws_security_group" "workloads" {
  name        = "${local.name}-workloads"
  description = "Panasa workloads (runtimes, Factory, Decision Authority): no internet egress"
  vpc_id      = aws_vpc.this.id
  tags        = merge(local.tags, { Name = "${local.name}-workloads" })
}

resource "aws_security_group" "endpoints" {
  name        = "${local.name}-endpoints"
  description = "Shared interface VPC endpoints: HTTPS from workloads only"
  vpc_id      = aws_vpc.this.id
  tags        = merge(local.tags, { Name = "${local.name}-endpoints" })
}

resource "aws_security_group" "database" {
  name        = "${local.name}-database"
  description = "PostgreSQL: 5432 from workloads only, no egress"
  vpc_id      = aws_vpc.this.id
  tags        = merge(local.tags, { Name = "${local.name}-database" })
}

resource "aws_vpc_security_group_ingress_rule" "endpoints_from_workloads" {
  security_group_id            = aws_security_group.endpoints.id
  referenced_security_group_id = aws_security_group.workloads.id
  ip_protocol                  = "tcp"
  from_port                    = 443
  to_port                      = 443
  description                  = "HTTPS to AWS APIs from workloads"
}

resource "aws_vpc_security_group_ingress_rule" "database_from_workloads" {
  security_group_id            = aws_security_group.database.id
  referenced_security_group_id = aws_security_group.workloads.id
  ip_protocol                  = "tcp"
  from_port                    = 5432
  to_port                      = 5432
  description                  = "PostgreSQL from workloads"
}

resource "aws_vpc_security_group_egress_rule" "workloads_to_endpoints" {
  security_group_id            = aws_security_group.workloads.id
  referenced_security_group_id = aws_security_group.endpoints.id
  ip_protocol                  = "tcp"
  from_port                    = 443
  to_port                      = 443
  description                  = "AWS APIs through interface endpoints"
}

resource "aws_vpc_security_group_egress_rule" "workloads_to_gateway_endpoints" {
  for_each          = { s3 = aws_vpc_endpoint.s3.prefix_list_id, dynamodb = aws_vpc_endpoint.dynamodb.prefix_list_id }
  security_group_id = aws_security_group.workloads.id
  prefix_list_id    = each.value
  ip_protocol       = "tcp"
  from_port         = 443
  to_port           = 443
  description       = "${each.key} through its gateway endpoint"
}

resource "aws_vpc_security_group_egress_rule" "workloads_to_database" {
  security_group_id            = aws_security_group.workloads.id
  referenced_security_group_id = aws_security_group.database.id
  ip_protocol                  = "tcp"
  from_port                    = 5432
  to_port                      = 5432
  description                  = "PostgreSQL"
}

# Service-to-service traffic inside the workload group (Factory -> runtime, runtime ->
# Decision Authority over mTLS, scanner) on the service ports only.
resource "aws_vpc_security_group_ingress_rule" "workloads_internal" {
  for_each                     = toset([for p in var.internal_service_ports : tostring(p)])
  security_group_id            = aws_security_group.workloads.id
  referenced_security_group_id = aws_security_group.workloads.id
  ip_protocol                  = "tcp"
  from_port                    = tonumber(each.value)
  to_port                      = tonumber(each.value)
  description                  = "Internal service port ${each.value}"
}

resource "aws_vpc_security_group_egress_rule" "workloads_internal" {
  for_each                     = toset([for p in var.internal_service_ports : tostring(p)])
  security_group_id            = aws_security_group.workloads.id
  referenced_security_group_id = aws_security_group.workloads.id
  ip_protocol                  = "tcp"
  from_port                    = tonumber(each.value)
  to_port                      = tonumber(each.value)
  description                  = "Internal service port ${each.value}"
}

# ---------------------------------------------------------------- VPC endpoints

resource "aws_vpc_endpoint" "s3" {
  vpc_id            = aws_vpc.this.id
  service_name      = "com.amazonaws.${local.region}.s3"
  vpc_endpoint_type = "Gateway"
  route_table_ids   = [aws_route_table.private.id]
  tags              = merge(local.tags, { Name = "${local.name}-s3" })
}

resource "aws_vpc_endpoint" "dynamodb" {
  vpc_id            = aws_vpc.this.id
  service_name      = "com.amazonaws.${local.region}.dynamodb"
  vpc_endpoint_type = "Gateway"
  route_table_ids   = [aws_route_table.private.id]
  tags              = merge(local.tags, { Name = "${local.name}-dynamodb" })
}

resource "aws_vpc_endpoint" "interface" {
  for_each            = toset(var.interface_endpoints)
  vpc_id              = aws_vpc.this.id
  service_name        = "com.amazonaws.${local.region}.${each.value}"
  vpc_endpoint_type   = "Interface"
  subnet_ids          = aws_subnet.app[*].id
  security_group_ids  = [aws_security_group.endpoints.id]
  private_dns_enabled = true
  tags                = merge(local.tags, { Name = "${local.name}-${each.value}" })
}

# Private DNS for service discovery (Cloud Map creates the Route 53 private hosted zone).
resource "aws_service_discovery_private_dns_namespace" "this" {
  name        = var.service_namespace
  description = "Panasa ${var.environment} internal service discovery"
  vpc         = aws_vpc.this.id
  tags        = local.tags
}

# ---------------------------------------------------------------- flow logs

resource "aws_cloudwatch_log_group" "flow_logs" {
  name              = "/panasa/${var.environment}/network/flow-logs"
  retention_in_days = var.flow_log_retention_days
  kms_key_id        = var.logs_kms_key_arn
  tags              = local.tags
}

resource "aws_iam_role" "flow_logs" {
  name = "${local.name}-flow-logs"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "vpc-flow-logs.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })
  tags = local.tags
}

resource "aws_iam_role_policy" "flow_logs" {
  name = "write-flow-logs"
  role = aws_iam_role.flow_logs.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = ["logs:CreateLogStream", "logs:PutLogEvents", "logs:DescribeLogStreams"]
      Resource = "${aws_cloudwatch_log_group.flow_logs.arn}:*"
    }]
  })
}

resource "aws_flow_log" "this" {
  vpc_id               = aws_vpc.this.id
  traffic_type         = "ALL"
  log_destination_type = "cloud-watch-logs"
  log_destination      = aws_cloudwatch_log_group.flow_logs.arn
  iam_role_arn         = aws_iam_role.flow_logs.arn
  tags                 = local.tags
}

# ---------------------------------------------------------------- published identifiers

locals {
  published = {
    vpc_id                  = aws_vpc.this.id
    vpc_cidr                = aws_vpc.this.cidr_block
    app_subnet_ids          = join(",", aws_subnet.app[*].id)
    data_subnet_ids         = join(",", aws_subnet.data[*].id)
    ingress_subnet_ids      = join(",", aws_subnet.public[*].id)
    workloads_sg_id         = aws_security_group.workloads.id
    endpoints_sg_id         = aws_security_group.endpoints.id
    database_sg_id          = aws_security_group.database.id
    service_namespace_id    = aws_service_discovery_private_dns_namespace.this.id
    service_namespace_name  = aws_service_discovery_private_dns_namespace.this.name
    s3_prefix_list_id       = aws_vpc_endpoint.s3.prefix_list_id
    s3_endpoint_id          = aws_vpc_endpoint.s3.id
    dynamodb_prefix_list_id = aws_vpc_endpoint.dynamodb.prefix_list_id
  }
}

resource "aws_ssm_parameter" "published" {
  for_each    = local.published
  name        = "${local.param_root}/${each.key}"
  description = "Owned by the environment network stack; read-only for every other stack"
  type        = "String"
  # An empty list (no ingress subnets) is published as a placeholder; SSM refuses "".
  value = each.value == "" ? "none" : each.value
  tags  = local.tags
}
