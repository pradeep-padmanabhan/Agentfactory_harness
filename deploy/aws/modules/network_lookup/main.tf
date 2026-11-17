# Read-only consumer view of the environment network (D16E G5). Platform services and every
# per-agent runtime use THIS module instead of creating network resources. It only reads the
# SSM parameters the environment network stack publishes; it creates nothing.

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

locals {
  root = "/panasa/${var.environment}/network"
  keys = toset([
    "vpc_id", "vpc_cidr", "app_subnet_ids", "data_subnet_ids", "ingress_subnet_ids",
    "workloads_sg_id", "endpoints_sg_id", "database_sg_id",
    "service_namespace_id", "service_namespace_name",
    "s3_prefix_list_id", "dynamodb_prefix_list_id", "s3_endpoint_id",
  ])
}

data "aws_ssm_parameter" "network" {
  for_each = local.keys
  name     = "${local.root}/${each.value}"
}

locals {
  v = { for k, p in data.aws_ssm_parameter.network : k => nonsensitive(p.value) }
}

output "vpc_id" {
  value = local.v["vpc_id"]
}

output "vpc_cidr" {
  value = local.v["vpc_cidr"]
}

output "app_subnet_ids" {
  value = split(",", local.v["app_subnet_ids"])
}

output "data_subnet_ids" {
  value = split(",", local.v["data_subnet_ids"])
}

output "ingress_subnet_ids" {
  value = local.v["ingress_subnet_ids"] == "none" ? [] : split(",", local.v["ingress_subnet_ids"])
}

output "workloads_security_group_id" {
  value = local.v["workloads_sg_id"]
}

output "endpoints_security_group_id" {
  value = local.v["endpoints_sg_id"]
}

output "database_security_group_id" {
  value = local.v["database_sg_id"]
}

output "service_namespace_id" {
  value = local.v["service_namespace_id"]
}

output "service_namespace_name" {
  value = local.v["service_namespace_name"]
}

output "s3_endpoint_id" {
  value = local.v["s3_endpoint_id"]
}
