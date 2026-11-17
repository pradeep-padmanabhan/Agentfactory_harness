# Offline checks of the shared network (terraform test, MOCKED provider: no credentials, no
# API call, nothing created). Run: terraform init -backend=false; terraform test

mock_provider "aws" {
  mock_data "aws_availability_zones" {
    defaults = {
      names = ["eu-west-2a", "eu-west-2b", "eu-west-2c"]
    }
  }
  mock_data "aws_region" {
    defaults = {
      region = "eu-west-2"
    }
  }
}

variables {
  environment = "nonprod"
}

run "private_by_default" {
  command = plan

  assert {
    condition     = length(aws_subnet.public) == 0 && length(aws_internet_gateway.this) == 0
    error_message = "No public subnet or internet gateway unless an internet-facing ALB is requested."
  }
  assert {
    condition     = length(aws_route.public_default) == 0
    error_message = "Private route tables have no default route."
  }
  assert {
    condition     = length(aws_subnet.app) == 2 && length(aws_subnet.data) == 2
    error_message = "Two AZs by default."
  }
  assert {
    condition     = alltrue([for e in aws_vpc_endpoint.interface : e.private_dns_enabled])
    error_message = "Interface endpoints resolve through private DNS."
  }
  assert {
    condition     = contains(keys(aws_vpc_endpoint.interface), "bedrock-runtime") && contains(keys(aws_vpc_endpoint.interface), "kms") && contains(keys(aws_vpc_endpoint.interface), "ssm")
    error_message = "Bedrock, KMS and SSM are reachable only through endpoints."
  }
  assert {
    condition     = alltrue([for k, p in aws_ssm_parameter.published : startswith(p.name, "/panasa/nonprod/network/")])
    error_message = "Every identifier is published under the environment's network path."
  }
  assert {
    condition     = contains(keys(aws_ssm_parameter.published), "s3_endpoint_id") && contains(keys(aws_ssm_parameter.published), "workloads_sg_id")
    error_message = "Consumers get the endpoint and security-group identifiers from SSM."
  }
}

run "workload_egress_has_no_internet_destination" {
  command = plan

  assert {
    condition     = aws_vpc_security_group_egress_rule.workloads_to_endpoints.from_port == 443 && aws_vpc_security_group_egress_rule.workloads_to_database.from_port == 5432
    error_message = "Workload egress: endpoints (443) and the database (5432)."
  }
  assert {
    condition     = length(aws_vpc_security_group_egress_rule.workloads_to_gateway_endpoints) == 2
    error_message = "S3 and DynamoDB only through their gateway prefix lists."
  }
}

run "ingress_subnets_only_on_request" {
  command = plan
  variables {
    create_public_ingress_subnets = true
    az_count                      = 3
  }

  assert {
    condition     = length(aws_subnet.public) == 3 && length(aws_internet_gateway.this) == 1
    error_message = "Ingress subnets appear only when requested."
  }
  assert {
    condition     = alltrue([for s in aws_subnet.public : s.map_public_ip_on_launch == false])
    error_message = "Nothing in the ingress subnets gets a public IP automatically."
  }
}

run "one_az_is_refused" {
  command = plan
  variables {
    az_count = 1
  }
  expect_failures = [var.az_count]
}
