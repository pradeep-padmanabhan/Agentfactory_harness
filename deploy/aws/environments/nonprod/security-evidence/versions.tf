terraform {
  required_version = ">= 1.10"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 6.0"
    }
  }
  # Partial configuration: `terraform init -backend-config=backend.hcl` (see backend.hcl.example).
  # State is per stack and per account; S3 native locking (use_lockfile), no DynamoDB table.
  backend "s3" {}
}

provider "aws" {
  region              = var.region
  allowed_account_ids = [var.logging_account_id] # refuse to run against any other account
  default_tags {
    tags = {
      "panasa:environment" = var.environment
      "panasa:managed-by"  = "terraform"
      "panasa:stack"       = "security-evidence"
    }
  }
}
