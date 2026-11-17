# The environment-owned shared network (G5): applied once per environment, before any
# platform or agent stack. Everything else reads /panasa/<environment>/network/*.
module "network" {
  source                        = "../../../modules/network"
  environment                   = var.environment
  cidr_block                    = var.cidr_block
  az_count                      = var.az_count
  create_public_ingress_subnets = var.create_public_ingress_subnets
  logs_kms_key_arn              = var.logs_kms_key_arn
}

variable "cidr_block" {
  type    = string
  default = "10.40.0.0/16"
}

variable "az_count" {
  type    = number
  default = 2
}

variable "create_public_ingress_subnets" {
  type    = bool
  default = false
}

variable "logs_kms_key_arn" {
  description = "Optional at first apply (the platform keys come later); re-apply to set it"
  type        = string
  default     = null
}

output "parameter_root" {
  value = module.network.parameter_root
}

output "interface_endpoints" {
  value = module.network.interface_endpoint_services
}
