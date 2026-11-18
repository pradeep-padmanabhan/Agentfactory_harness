variable "environment" {
  type = string
}

variable "name" {
  description = "Service name (e.g. control-plane, decision-authority, runtime-<agent>)"
  type        = string
  validation {
    condition     = can(regex("^[a-z][a-z0-9-]{1,40}$", var.name))
    error_message = "name must be lowercase letters, digits and dashes (max 41)."
  }
}

variable "image" {
  description = "Image by digest only: <registry>/<repo>@sha256:<64 hex>"
  type        = string
  validation {
    condition     = can(regex("^[^@:]+(:[0-9]+)?/[^@:]+@sha256:[0-9a-f]{64}$", var.image))
    error_message = "Deploy by digest only (F11); tags are refused."
  }
}

variable "ecr_repository_arn" {
  type = string
}

variable "cluster_arn" {
  type = string
}

variable "cpu" {
  type    = number
  default = 512
}

variable "memory" {
  type    = number
  default = 1024
}

variable "cpu_architecture" {
  type    = string
  default = "X86_64"
}

variable "container_port" {
  type    = number
  default = 8080
}

variable "container_user" {
  description = "Numeric non-root UID:GID (matches the image)"
  type        = string
  default     = "10001:10001"
  validation {
    condition     = !startswith(var.container_user, "0")
    error_message = "Containers never run as root."
  }
}

variable "stop_timeout_seconds" {
  type    = number
  default = 30
}

variable "environment_variables" {
  description = "Non-secret configuration only"
  type        = map(string)
  default     = {}
  validation {
    condition = alltrue([
      for k, v in var.environment_variables :
      !can(regex("(?i)(password|secret|token|private_key|api_key)", k)) ||
      (can(regex("_FILE$", k)) && startswith(v, "/dev/shm/"))
    ])
    error_message = "Secrets go in var.secret_files (Secrets Manager references delivered to tmpfs files), never in environment variables. Only *_FILE paths under /dev/shm/ may name them."
  }
  validation {
    # The local mock authentication must never reach an AWS deployment (D16E G3).
    condition     = !contains(keys(var.environment_variables), "PANASA_DEPLOYMENT_TARGET") || try(var.environment_variables["PANASA_DEPLOYMENT_TARGET"], "") != "local"
    error_message = "PANASA_DEPLOYMENT_TARGET=local (local mock auth) is refused in AWS deployments."
  }
  validation {
    # H-6: the orchestrator test switch is only ever set through var.orchestrator_test_window
    # (separately approved H6-NP window, non-production only).
    condition     = !contains(keys(var.environment_variables), "PANASA_ORCHESTRATOR_TEST_ACTIVATION")
    error_message = "PANASA_ORCHESTRATOR_TEST_ACTIVATION may not be set through environment_variables."
  }
}

variable "secrets" {
  description = "SUPERSEDED (D16F-C2, AR-1118-9): ECS environment injection of secret values. Must stay empty; use secret_files."
  type        = map(string)
  default     = {}
  validation {
    condition     = length(var.secrets) == 0
    error_message = "D16F-C2: secret values are never injected as environment variables. Use secret_files (delivered to tmpfs by the container start-up step)."
  }
}

variable "secret_files" {
  description = "D16F-C2: file name under secret_root => { arn = full Secrets Manager ARN, json_key = optional member }. Read at start-up by the container's separate start-up step through the TASK role, which may read exactly these ARNs."
  type = map(object({
    arn      = string
    json_key = optional(string)
  }))
  default = {}
  validation {
    condition     = alltrue([for _, f in var.secret_files : can(regex("^arn:aws[a-z-]*:secretsmanager:[a-z0-9-]+:[0-9]{12}:secret:[A-Za-z0-9/_+=.@-]+$", f.arn))])
    error_message = "secret_files ARNs must be full Secrets Manager secret ARNs (no wildcards, no names)."
  }
  validation {
    condition     = alltrue([for n, _ in var.secret_files : can(regex("^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$", n))]) && length(var.secret_files) <= 32
    error_message = "secret_files names are plain file names (no separators), at most 32 files."
  }
}

variable "secret_root" {
  description = "tmpfs directory the start-up step writes secret files to (verified as tmpfs at start-up, fail closed)"
  type        = string
  default     = "/dev/shm/panasa-secrets"
  validation {
    condition     = can(regex("^/dev/shm/[A-Za-z0-9._-]+$", var.secret_root))
    error_message = "secret_root must be a directory directly under /dev/shm (memory-backed)."
  }
}

variable "orchestrator_test_window" {
  description = "H6-NP ONLY: an approved, time-boxed orchestrator test window (null = H-6 refuses orchestrators, the default)"
  type = object({
    approval_ref = string
  })
  default = null
  validation {
    condition     = var.orchestrator_test_window == null || !contains(["prod", "production", "live"], lower(var.environment))
    error_message = "The orchestrator test window is refused in any production environment."
  }
  validation {
    condition     = var.orchestrator_test_window == null || try(length(var.orchestrator_test_window.approval_ref) >= 6, false)
    error_message = "An H6-NP window needs the recorded approval reference."
  }
}

variable "secrets_kms_key_arn" {
  type    = string
  default = null
}

variable "task_policy_json" {
  description = "The task role's only permissions (least privilege, written by the caller)"
  type        = string
  default     = null
}

variable "permissions_boundary_arn" {
  description = "Permissions boundary for both roles (required by the apply role's CreateRole condition)"
  type        = string
}

variable "subnet_ids" {
  type = list(string)
}

variable "security_group_ids" {
  type = list(string)
}

variable "service_namespace_id" {
  type    = string
  default = null
}

variable "target_group_arn" {
  type    = string
  default = null
}

variable "desired_count" {
  type    = number
  default = 1
}

variable "health_check_command" {
  description = "Container health check (exec form), e.g. the image's stdlib probe"
  type        = list(string)
}

variable "logs_kms_key_arn" {
  type    = string
  default = null
}

variable "log_retention_days" {
  type    = number
  default = 30
}

variable "tags" {
  type    = map(string)
  default = {}
}
