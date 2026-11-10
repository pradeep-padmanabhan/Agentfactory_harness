output "parameter_name" {
  description = "The SSM parameter holding the trust document v2."
  value       = aws_ssm_parameter.trust.name
}

output "parameter_arn" {
  description = "The SSM parameter ARN (the only resource workloads may read)."
  value       = aws_ssm_parameter.trust.arn
}

output "publisher_role_arn" {
  description = "The customer-controlled trust publisher role."
  value       = aws_iam_role.publisher.arn
}

output "workload_read_policy_arn" {
  description = "The read-only policy attached to each workload role."
  value       = aws_iam_policy.workload_read.arn
}
