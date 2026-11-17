variable "region" {
  type    = string
  default = "eu-west-2"
}

variable "environment" {
  type    = string
  default = "nonprod"
  validation {
    condition     = !contains(["prod", "production", "live"], lower(var.environment))
    error_message = "This environment set is non-production only."
  }
}

variable "logging_account_id" {
  description = "Target account id (placeholder in the example tfvars)"
  type        = string
  validation {
    condition     = can(regex("^[0-9]{12}$", var.logging_account_id))
    error_message = "Account id must be 12 digits."
  }
}
