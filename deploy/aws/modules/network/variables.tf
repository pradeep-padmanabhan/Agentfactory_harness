variable "name_prefix" {
  description = "Resource name prefix"
  type        = string
  default     = "panasa"
}

variable "environment" {
  description = "Environment name (e.g. nonprod). Never 'production' in the Panasa non-production account."
  type        = string
  validation {
    condition     = can(regex("^[a-z][a-z0-9-]{1,20}$", var.environment))
    error_message = "environment must be a short lowercase name."
  }
}

variable "cidr_block" {
  description = "VPC CIDR (a /16 is carved into /20 subnets)"
  type        = string
  default     = "10.40.0.0/16"
  validation {
    condition     = can(cidrnetmask(var.cidr_block)) && tonumber(split("/", var.cidr_block)[1]) <= 16
    error_message = "cidr_block must be a valid /16 or larger."
  }
}

variable "az_count" {
  description = "Availability zones (2 or 3)"
  type        = number
  default     = 2
  validation {
    condition     = var.az_count >= 2 && var.az_count <= 3
    error_message = "az_count must be 2 or 3."
  }
}

variable "create_public_ingress_subnets" {
  description = "Create public subnets for an internet-facing load balancer ONLY. Workloads never use them."
  type        = bool
  default     = false
}

variable "interface_endpoints" {
  description = "Interface endpoint service suffixes (R17 / F6). Workloads reach AWS APIs only through these."
  type        = list(string)
  default = [
    "sts",
    "kms",
    "ssm",
    "secretsmanager",
    "ecr.api",
    "ecr.dkr",
    "logs",
    "monitoring",
    "xray",
    "sns",
    "bedrock-runtime",
  ]
}

variable "internal_service_ports" {
  description = "Service ports allowed between workloads (Factory, runtimes, Decision Authority, scanner gateway)"
  type        = list(number)
  default     = [8080, 8443, 3310]
}

variable "service_namespace" {
  description = "Private DNS namespace for service discovery"
  type        = string
  default     = "panasa.internal"
}

variable "logs_kms_key_arn" {
  description = "Customer-managed KMS key for the flow-log group (from the platform keys stack)"
  type        = string
  default     = null
}

variable "flow_log_retention_days" {
  description = "Flow-log retention"
  type        = number
  default     = 90
}

variable "tags" {
  description = "Common tags"
  type        = map(string)
  default     = {}
}
