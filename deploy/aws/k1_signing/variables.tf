variable "signing_keys" {
  description = "Panasa key id => binding. One current key per (purpose, tenant, environment) is enforced by the signer configuration (kms_bound_signing)."
  type = map(object({
    purpose     = string # activation | activation_revocation | revocation_checkpoint | delivery_manifest | operator_assertion | trust_document
    tenant_id   = string
    environment = string # production | development | test
    algorithm   = string # ECDSA_P256_SHA256 (approval items, trust documents) | ED25519 (operator_assertion only; K1-D1)
  }))
  validation {
    condition = alltrue([
      for k, v in var.signing_keys :
      contains(["ECDSA_P256_SHA256", "ED25519"], v.algorithm) && contains(["production", "development", "test"], v.environment)
    ])
    error_message = "algorithm must be ECDSA_P256_SHA256 or ED25519; environment production, development or test."
  }
}

variable "approval_signer_role_arn" {
  description = "The customer approval system role: the ONLY principal that can sign approval items."
  type        = string
}

variable "factory_signer_role_arn" {
  description = "The Factory task role: the ONLY principal that can sign operator assertions."
  type        = string
}

variable "trust_signer_role_arn" {
  description = "K2-D1: the customer trust-signing role, the ONLY principal that can sign trust documents. Never an SSM writer."
  type        = string
}

variable "ssm_writer_role_arns" {
  description = "Roles that can write the trust parameter (the k2_trust publisher role): refused as signers."
  type        = list(string)
}

variable "key_admin_role_arns" {
  description = "Customer key-administration roles: manage policy and lifecycle, never sign."
  type        = list(string)
}

variable "public_key_reader_arns" {
  description = "Roles that export public keys (the K-2 trust publisher, the PV-K1 reader)."
  type        = list(string)
}

variable "tags" {
  type    = map(string)
  default = {}
}
