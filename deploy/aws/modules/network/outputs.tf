output "vpc_id" {
  value = aws_vpc.this.id
}

output "app_subnet_ids" {
  value = aws_subnet.app[*].id
}

output "data_subnet_ids" {
  value = aws_subnet.data[*].id
}

output "ingress_subnet_ids" {
  value = aws_subnet.public[*].id
}

output "workloads_security_group_id" {
  value = aws_security_group.workloads.id
}

output "endpoints_security_group_id" {
  value = aws_security_group.endpoints.id
}

output "database_security_group_id" {
  value = aws_security_group.database.id
}

output "service_namespace_id" {
  value = aws_service_discovery_private_dns_namespace.this.id
}

output "parameter_root" {
  description = "SSM path under which every identifier is published for consuming stacks"
  value       = local.param_root
}

output "interface_endpoint_services" {
  value = sort(keys(aws_vpc_endpoint.interface))
}
