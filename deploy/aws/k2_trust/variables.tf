variable "deployment" {
  description = "Deployment identifier (one trust parameter per deployment)."
  type        = string
  validation {
    condition     = can(regex("^[a-z0-9][a-z0-9-]{1,40}$", var.deployment))
    error_message = "deployment: lower-case letters, digits and hyphens, 2-41 characters."
  }
}

variable "publisher_principal_arns" {
  description = "Customer key-administration principals allowed to assume the publisher role. Never a Panasa principal, never a workload role."
  type        = list(string)
  validation {
    condition     = length(var.publisher_principal_arns) > 0 && alltrue([for a in var.publisher_principal_arns : !strcontains(a, "*")])
    error_message = "publisher_principal_arns: at least one explicit ARN, no wildcards."
  }
}

variable "signing_key_arns" {
  description = "The KMS asymmetric signing keys (K-1) whose PUBLIC keys the publisher may read."
  type        = list(string)
  validation {
    condition     = length(var.signing_key_arns) > 0 && alltrue([for a in var.signing_key_arns : !strcontains(a, "*")])
    error_message = "signing_key_arns: at least one explicit key ARN, no wildcards."
  }
}

variable "workload_role_names" {
  description = "IAM role names of the runtimes and the Decision Authority that read the trust document."
  type        = list(string)
}

variable "tags" {
  description = "Tags applied to every resource."
  type        = map(string)
  default     = {}
}
