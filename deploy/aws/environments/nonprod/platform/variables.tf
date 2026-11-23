variable "key_admin_role_arns" {
  type = list(string)
}

variable "permissions_boundary_arn" {
  description = "From the cicd-workload stack (every service role carries it)"
  type        = string
}

variable "image_digests" {
  description = "Approved image digests (sha256:<64 hex>) per platform service"
  type        = map(string)
  validation {
    condition     = alltrue([for k in ["control-plane", "decision-authority"] : can(regex("^sha256:[0-9a-f]{64}$", lookup(var.image_digests, k, "")))])
    error_message = "image_digests needs sha256 digests for control-plane and decision-authority."
  }
}

variable "health_check_commands" {
  description = "Container health checks per service (exec form; must match the images)"
  type        = map(list(string))
}

variable "console_hostname" {
  type = string
}

variable "console_certificate_arn" {
  type = string
}

variable "console_allowed_cidrs" {
  type = list(string)
}

variable "internet_facing_console" {
  type    = bool
  default = false
}

variable "synthetic_tenants" {
  description = "Synthetic test tenants only (no customer data in Panasa non-production)"
  type        = list(string)
  default     = ["synthetic-a", "synthetic-b"]
}

variable "break_glass_role_arn" {
  type = string
}

variable "artifact_delivery" {
  description = <<-EOT
    How the Factory delivers agent versions to the tenant runtimes (D16F-R3, AR-1123-1):
    "control" (F2 control channel) or "artifact-store" (publish to the artifact bucket; the
    tenant runtimes pull). Keep "control" until F5 wires the runtimes' S3 retrieval.
  EOT
  type        = string
  default     = "control"
  validation {
    condition     = contains(["control", "artifact-store"], var.artifact_delivery)
    error_message = "artifact_delivery must be control or artifact-store."
  }
}
