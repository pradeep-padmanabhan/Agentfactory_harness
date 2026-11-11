output "key_arns" {
  description = "Panasa key id => KMS key ARN (the signer binding configuration)."
  value       = { for k, key in aws_kms_key.signing : k => key.arn }
}
